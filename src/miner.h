#pragma once

#include <atomic>
#include <cstdint>
#include <string>
#include <thread>
#include <vector>

namespace verusminer {
namespace stratum {
struct Job;
class StratumClient;
}
}

namespace verusminer {

struct Work {
    std::string job_id;
    std::vector<std::uint8_t> header_prefix;
    std::vector<std::uint8_t> target;
    std::string extranonce2;
    std::string ntime;
};

class Miner {
public:
    Miner();
    ~Miner();
    void attach_stratum_client(stratum::StratumClient* client);
    void set_thread_count(unsigned int threads);
    void start();
    void start(const stratum::Job& job);
    Work build_work_from_job(const stratum::Job& job);
    void stop();

private:
    stratum::StratumClient* stratum_client;
    std::atomic<bool> stop_requested;
    std::atomic<std::uint64_t> hashes_done;
    unsigned int configured_thread_count;
    std::vector<std::thread> mining_threads;
    std::thread hashrate_thread;
};

}  // namespace verusminer
