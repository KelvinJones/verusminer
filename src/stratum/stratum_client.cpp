#include "stratum/stratum_client.h"

#include <chrono>
#include <cerrno>
#include <cstring>
#include <iostream>
#include <limits>
#include <string>
#include <vector>

#include <netdb.h>
#include <sys/socket.h>
#include <unistd.h>
#include "../../build/_deps/nlohmann_json-src/single_include/nlohmann/json.hpp"

namespace verusminer {
namespace stratum {

namespace {

using json = nlohmann::json;

std::uint64_t unix_time_ms() {
    const auto now = std::chrono::system_clock::now().time_since_epoch();
    return static_cast<std::uint64_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(now).count());
}

bool send_all(int sockfd, const std::string& payload) {
    std::size_t total_sent = 0;
    while (total_sent < payload.size()) {
        const ssize_t sent = send(sockfd,
                                  payload.data() + total_sent,
                                  payload.size() - total_sent,
                                  0);
        if (sent <= 0) {
            return false;
        }
        total_sent += static_cast<std::size_t>(sent);
    }
    return true;
}

std::vector<std::string> read_string_array(const json& value) {
    std::vector<std::string> result;
    if (!value.is_array()) {
        return result;
    }

    result.reserve(value.size());
    for (const json& item : value) {
        if (item.is_string()) {
            result.push_back(item.get<std::string>());
        } else {
            result.push_back(item.dump());
        }
    }
    return result;
}

}  // namespace

StratumClient::StratumClient()
    : sockfd(-1),
      extranonce2_size(0),
      subscribed(false),
      authorized(false),
    difficulty(0.0),
    next_submit_id(4) {}

bool StratumClient::connect(const std::string& url, const std::string& port) {
    if (sockfd >= 0) {
        close(sockfd);
        sockfd = -1;
    }

    addrinfo hints = {};
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;

    addrinfo* results = nullptr;
    const int resolve_status = getaddrinfo(url.c_str(), port.c_str(), &hints, &results);
    if (resolve_status != 0) {
        std::cerr << "Stratum resolve failed: " << gai_strerror(resolve_status) << '\n';
        return false;
    }

    for (addrinfo* candidate = results; candidate != nullptr; candidate = candidate->ai_next) {
        const int candidate_fd = socket(candidate->ai_family, candidate->ai_socktype, candidate->ai_protocol);
        if (candidate_fd < 0) {
            continue;
        }

        if (::connect(candidate_fd, candidate->ai_addr, candidate->ai_addrlen) == 0) {
            sockfd = candidate_fd;
            freeaddrinfo(results);
            return true;
        }

        close(candidate_fd);
    }

    std::cerr << "Stratum connect failed: " << std::strerror(errno) << '\n';
    freeaddrinfo(results);
    return false;
}

bool StratumClient::subscribe() {
    if (sockfd < 0) {
        return false;
    }

    const json request = {
        {"id", 1},
        {"method", "mining.subscribe"},
        {"params", json::array()}
    };

    std::lock_guard<std::mutex> lock(send_mutex);
    return send_all(sockfd, request.dump() + "\n");
}

bool StratumClient::authorize(const std::string& wallet) {
    if (sockfd < 0) {
        return false;
    }

    worker_name = wallet;
    const json request = {
        {"id", 2},
        {"method", "mining.authorize"},
        {"params", json::array({wallet, "x"})}
    };

    std::lock_guard<std::mutex> lock(send_mutex);
    return send_all(sockfd, request.dump() + "\n");
}

bool StratumClient::read_loop() {
    if (sockfd < 0) {
        return false;
    }

    char chunk[4096];
    std::string buffer;

    auto process_message = [this](std::string message) {
        if (!message.empty() && message.back() == '\r') {
            message.pop_back();
        }
        if (message.empty()) {
            return;
        }

        std::cout << message << std::endl;

        try {
            const json parsed = json::parse(message);

            if (parsed.contains("method") && parsed["method"].is_string()) {
                const std::string method = parsed["method"].get<std::string>();
                const json params = parsed.value("params", json::array());

                if (method == "mining.notify" && params.is_array() && params.size() >= 9) {
                    current_job.job_id = params[0].is_string() ? params[0].get<std::string>() : params[0].dump();
                    current_job.extranonce1 = extranonce1;
                    current_job.extranonce2_size = extranonce2_size;

                    const bool looks_like_verus_notify =
                        params[1].is_string() && params[1].get<std::string>().size() == 8 &&
                        params[2].is_string() && params[2].get<std::string>().size() == 64 &&
                        params[5].is_string() && params[5].get<std::string>().size() == 8 &&
                        params[6].is_string() && params[6].get<std::string>().size() == 8 &&
                        params[7].is_boolean();

                    if (looks_like_verus_notify) {
                        current_job.version = params[1].get<std::string>();
                        current_job.prevhash = params[2].get<std::string>();
                        current_job.coinb1 = params[3].is_string() ? params[3].get<std::string>() : params[3].dump();
                        current_job.coinb2 = params[4].is_string() ? params[4].get<std::string>() : params[4].dump();
                        current_job.merkle_branch.clear();
                        current_job.ntime = params[5].get<std::string>();
                        current_job.nbits = params[6].get<std::string>();
                        current_job.clean_jobs = params[7].get<bool>();
                        current_job.extra_payload = params[8].is_string() ? params[8].get<std::string>() : params[8].dump();
                        current_job.share_target = current_target;
                    } else {
                        current_job.prevhash = params[1].is_string() ? params[1].get<std::string>() : params[1].dump();
                        current_job.coinb1 = params[2].is_string() ? params[2].get<std::string>() : params[2].dump();
                        current_job.coinb2 = params[3].is_string() ? params[3].get<std::string>() : params[3].dump();
                        current_job.merkle_branch = read_string_array(params[4]);
                        current_job.version = params[5].is_string() ? params[5].get<std::string>() : params[5].dump();
                        current_job.nbits = params[6].is_string() ? params[6].get<std::string>() : params[6].dump();
                        current_job.ntime = params[7].is_string() ? params[7].get<std::string>() : params[7].dump();
                        current_job.clean_jobs = params[8].is_boolean() ? params[8].get<bool>() : false;
                        current_job.extra_payload.clear();
                        current_job.share_target = current_target;
                    }
                    if (on_new_job) {
                        on_new_job(current_job);
                    }
                } else if (method == "mining.set_difficulty" && params.is_array() && !params.empty()) {
                    difficulty = params[0].is_number() ? params[0].get<double>() : 0.0;
                } else if (method == "mining.set_target" && params.is_array() && !params.empty()) {
                    if (params[0].is_string()) {
                        current_target = params[0].get<std::string>();
                    }
                }
            } else if (parsed.contains("id") && parsed["id"].is_number_integer()) {
                const int id = parsed["id"].get<int>();
                if (id == 1 && parsed.contains("result") && parsed["result"].is_array() &&
                    parsed["result"].size() >= 2) {
                    const json& result = parsed["result"];
                    extranonce1 = result[1].is_string() ? result[1].get<std::string>() : std::string();
                    if (result.size() >= 3) {
                        if (result[2].is_number_integer()) {
                            extranonce2_size = result[2].get<int>();
                        } else if (result[2].is_number_unsigned() &&
                                   result[2].get<std::uint64_t>() <=
                                       static_cast<std::uint64_t>(std::numeric_limits<int>::max())) {
                            extranonce2_size = static_cast<int>(result[2].get<std::uint64_t>());
                        }
                    } else {
                        extranonce2_size = 0;
                    }
                    subscribed = true;
                } else if (id == 2 && parsed.contains("result") && parsed["result"].is_boolean()) {
                    authorized = parsed["result"].get<bool>();
                    } else {
                        PendingShare pending;
                        bool has_pending = false;
                        {
                            std::lock_guard<std::mutex> pending_lock(pending_shares_mutex);
                            const auto it = pending_shares.find(id);
                            if (it != pending_shares.end()) {
                                pending = it->second;
                                pending_shares.erase(it);
                                has_pending = true;
                            }
                        }

                        if (has_pending) {
                            const std::uint64_t now_ms = unix_time_ms();
                            const std::uint64_t latency_ms = now_ms >= pending.submit_ts_ms
                                ? (now_ms - pending.submit_ts_ms)
                                : 0;

                            const std::string result_text =
                                parsed.contains("result") ? parsed["result"].dump() : "null";
                            const std::string error_text =
                                parsed.contains("error") ? parsed["error"].dump() : "null";

                            std::cout << "SHARE_RESPONSE"
                                      << " ts_ms=" << now_ms
                                      << " req_id=" << id
                                      << " latency_ms=" << latency_ms
                                      << " job_id=" << pending.job_id
                                      << " result=" << result_text
                                      << " error=" << error_text
                                      << std::endl;
                        }
                }
            }
        } catch (const json::parse_error& error) {
            std::cerr << "Stratum JSON parse failed: " << error.what() << '\n';
        }
    };

    while (true) {
        const ssize_t bytes_read = recv(sockfd, chunk, sizeof(chunk), 0);
        if (bytes_read == 0) {
            if (!buffer.empty()) {
                std::size_t start = 0;
                std::size_t pos = buffer.find('\n');
                while (pos != std::string::npos) {
                    process_message(buffer.substr(start, pos - start));
                    start = pos + 1;
                    pos = buffer.find('\n', start);
                }
                if (start < buffer.size()) {
                    process_message(buffer.substr(start));
                }
            }
            close(sockfd);
            sockfd = -1;
            return true;
        }

        if (bytes_read < 0) {
            std::cerr << "Stratum read failed: " << std::strerror(errno) << '\n';
            close(sockfd);
            sockfd = -1;
            return false;
        }

        buffer.append(chunk, static_cast<std::size_t>(bytes_read));

        std::size_t newline_pos = 0;
        while ((newline_pos = buffer.find('\n')) != std::string::npos) {
            std::string message = buffer.substr(0, newline_pos);
            process_message(std::move(message));

            buffer.erase(0, newline_pos + 1);
        }
    }
}

bool StratumClient::submit_share(const std::string& job_id,
                                 const std::string& extranonce2,
                                 const std::string& ntime,
                                 const std::string& nonce) {
    if (sockfd < 0 || worker_name.empty()) {
        return false;
    }

    if (ntime.size() != 8 || nonce.size() != 8) {
        std::cerr << "Rejecting local submit: invalid ntime/nonce length"
                  << " ntime=" << ntime.size()
                  << " nonce=" << nonce.size() << '\n';
        return false;
    }

    json params = json::array({worker_name, job_id});
    if (!extranonce2.empty()) {
        params.push_back(extranonce2);
    }
    params.push_back(ntime);
    params.push_back(nonce);

    const int submit_id = next_submit_id.fetch_add(1);
    const std::uint64_t submit_ts_ms = unix_time_ms();

    const json request = {
        {"id", submit_id},
        {"method", "mining.submit"},
        {"params", std::move(params)}
    };

    {
        std::lock_guard<std::mutex> pending_lock(pending_shares_mutex);
        pending_shares[submit_id] = PendingShare{submit_ts_ms, job_id, extranonce2, ntime, nonce};
    }

    std::cout << "SHARE_SUBMIT"
              << " ts_ms=" << submit_ts_ms
              << " req_id=" << submit_id
              << " job_id=" << job_id
              << " extranonce2_len=" << extranonce2.size()
              << " ntime=" << ntime
              << " nonce=" << nonce
              << std::endl;

    std::lock_guard<std::mutex> lock(send_mutex);
    const bool sent = send_all(sockfd, request.dump() + "\n");
    if (!sent) {
        std::lock_guard<std::mutex> pending_lock(pending_shares_mutex);
        pending_shares.erase(submit_id);
    }
    return sent;
}

}  // namespace stratum
}  // namespace verusminer
