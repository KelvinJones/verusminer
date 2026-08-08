#pragma once

#include <cstdint>
#include <functional>
#include <mutex>
#include <atomic>
#include <string>
#include <unordered_map>
#include <vector>

namespace verusminer {
namespace stratum {

struct Job {
    std::string job_id;
    std::string prevhash;
    std::string coinb1;
    std::string coinb2;
    std::string extranonce1;
    int extranonce2_size = 0;
    std::vector<std::string> merkle_branch;
    std::string version;
    std::string nbits;
    std::string ntime;
    std::string share_target;
    std::string extra_payload;
    bool clean_jobs = false;
};

class StratumClient {
public:
    StratumClient();
    bool connect(const std::string& url, const std::string& port);
    bool subscribe();
    bool authorize(const std::string& wallet);
    bool read_loop();
    bool submit_share(const std::string& job_id,
                      const std::string& extranonce2,
                      const std::string& ntime,
                      const std::string& nonce);

    std::function<void(const Job&)> on_new_job;

private:
    struct PendingShare {
        std::uint64_t submit_ts_ms = 0;
        std::string job_id;
        std::string extranonce2;
        std::string ntime;
        std::string nonce;
    };

    int sockfd;
    std::string extranonce1;
    int extranonce2_size;
    std::string worker_name;
    bool subscribed;
    bool authorized;
    double difficulty;
    std::string current_target;
    std::mutex send_mutex;
    std::mutex pending_shares_mutex;
    std::atomic<int> next_submit_id;
    std::unordered_map<int, PendingShare> pending_shares;
    Job current_job;
};

}  // namespace stratum
}  // namespace verusminer
