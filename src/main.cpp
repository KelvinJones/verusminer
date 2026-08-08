#include "miner.h"
#include "stratum/stratum_client.h"

#include <chrono>
#include <exception>
#include <iostream>
#include <string>
#include <thread>

namespace {

void print_usage(const char* program_name) {
    std::cerr << "Usage: " << program_name
              << " --stratum <host> --port <port> --user <wallet> --threads <N> [--reconnect-delay <seconds>]" << std::endl;
}

}  // namespace

int main(int argc, char* argv[]) {
    std::string stratum_host;
    std::string stratum_port;
    std::string wallet;
    unsigned int thread_count = 0;
    unsigned int reconnect_delay_seconds = 5;

    for (int index = 1; index < argc; ++index) {
        const std::string arg = argv[index];

        if (arg == "--stratum" || arg == "--port" || arg == "--user" || arg == "--threads" ||
            arg == "--reconnect-delay") {
            if (index + 1 >= argc) {
                print_usage(argv[0]);
                return 1;
            }

            const std::string value = argv[++index];
            if (arg == "--stratum") {
                stratum_host = value;
            } else if (arg == "--port") {
                stratum_port = value;
            } else if (arg == "--user") {
                wallet = value;
            } else if (arg == "--threads") {
                try {
                    const unsigned long parsed = std::stoul(value);
                    if (parsed == 0) {
                        print_usage(argv[0]);
                        return 1;
                    }
                    thread_count = static_cast<unsigned int>(parsed);
                } catch (const std::exception&) {
                    print_usage(argv[0]);
                    return 1;
                }
            } else {
                try {
                    const unsigned long parsed = std::stoul(value);
                    reconnect_delay_seconds = static_cast<unsigned int>(parsed);
                } catch (const std::exception&) {
                    print_usage(argv[0]);
                    return 1;
                }
            }
            continue;
        }

        print_usage(argv[0]);
        return 1;
    }

    if (stratum_host.empty() || stratum_port.empty() || wallet.empty() || thread_count == 0) {
        print_usage(argv[0]);
        return 1;
    }

    verusminer::Miner miner;
    verusminer::stratum::StratumClient stratum_client;

    miner.attach_stratum_client(&stratum_client);
    miner.set_thread_count(thread_count);

    stratum_client.on_new_job = [&miner](const verusminer::stratum::Job& job) {
        miner.start(job);
    };

    while (true) {
        if (!stratum_client.connect(stratum_host, stratum_port)) {
            std::cerr << "Failed to connect to Stratum server; retrying in "
                      << reconnect_delay_seconds << "s" << std::endl;
            std::this_thread::sleep_for(std::chrono::seconds(reconnect_delay_seconds));
            continue;
        }

        if (!stratum_client.subscribe()) {
            std::cerr << "Failed to subscribe; retrying in "
                      << reconnect_delay_seconds << "s" << std::endl;
            std::this_thread::sleep_for(std::chrono::seconds(reconnect_delay_seconds));
            continue;
        }

        if (!stratum_client.authorize(wallet)) {
            std::cerr << "Failed to authorize; retrying in "
                      << reconnect_delay_seconds << "s" << std::endl;
            std::this_thread::sleep_for(std::chrono::seconds(reconnect_delay_seconds));
            continue;
        }

        if (!stratum_client.read_loop()) {
            std::cerr << "Stratum read loop failed; reconnecting in "
                      << reconnect_delay_seconds << "s" << std::endl;
        } else {
            std::cerr << "Stratum connection closed; reconnecting in "
                      << reconnect_delay_seconds << "s" << std::endl;
        }

        miner.stop();
        std::this_thread::sleep_for(std::chrono::seconds(reconnect_delay_seconds));
    }
}
