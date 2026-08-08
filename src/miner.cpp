#include "miner.h"

#include "stratum/stratum_client.h"

#include "verushash/verus_hash.h"

#include "util/hex.h"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <iomanip>
#include <iostream>
#include <limits>
#include <random>
#include <stdexcept>
#include <thread>
#include <vector>

namespace {

constexpr std::uint32_t kSha256Init[8] = {
	0x6a09e667u,
	0xbb67ae85u,
	0x3c6ef372u,
	0xa54ff53au,
	0x510e527fu,
	0x9b05688cu,
	0x1f83d9abu,
	0x5be0cd19u,
};

constexpr std::uint32_t kSha256RoundConstants[64] = {
	0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u,
	0x923f82a4u, 0xab1c5ed5u, 0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u,
	0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u, 0xe49b69c1u, 0xefbe4786u,
	0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
	0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u,
	0x06ca6351u, 0x14292967u, 0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u,
	0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u, 0xa2bfe8a1u, 0xa81a664bu,
	0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
	0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au,
	0x5b9cca4fu, 0x682e6ff3u, 0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
	0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u,
};

inline std::uint32_t rotr(std::uint32_t value, std::uint32_t shift) {
	return (value >> shift) | (value << (32u - shift));
}

inline std::uint32_t load_be32(const std::uint8_t* input) {
	return (static_cast<std::uint32_t>(input[0]) << 24) |
		   (static_cast<std::uint32_t>(input[1]) << 16) |
		   (static_cast<std::uint32_t>(input[2]) << 8) |
		   static_cast<std::uint32_t>(input[3]);
}

void store_be32(std::uint32_t value, std::uint8_t* output) {
	output[0] = static_cast<std::uint8_t>(value >> 24);
	output[1] = static_cast<std::uint8_t>(value >> 16);
	output[2] = static_cast<std::uint8_t>(value >> 8);
	output[3] = static_cast<std::uint8_t>(value);
}

void store_le32(std::uint32_t value, std::vector<std::uint8_t>& output) {
	output.push_back(static_cast<std::uint8_t>(value));
	output.push_back(static_cast<std::uint8_t>(value >> 8));
	output.push_back(static_cast<std::uint8_t>(value >> 16));
	output.push_back(static_cast<std::uint8_t>(value >> 24));
}

void sha256_compress(const std::uint8_t block[64], std::uint32_t state[8]) {
	std::uint32_t schedule[64];
	for (std::size_t index = 0; index < 16; ++index) {
		schedule[index] = load_be32(block + (index * 4));
	}
	for (std::size_t index = 16; index < 64; ++index) {
		const std::uint32_t s0 = rotr(schedule[index - 15], 7) ^ rotr(schedule[index - 15], 18) ^
								 (schedule[index - 15] >> 3);
		const std::uint32_t s1 = rotr(schedule[index - 2], 17) ^ rotr(schedule[index - 2], 19) ^
								 (schedule[index - 2] >> 10);
		schedule[index] = schedule[index - 16] + s0 + schedule[index - 7] + s1;
	}

	std::uint32_t a = state[0];
	std::uint32_t b = state[1];
	std::uint32_t c = state[2];
	std::uint32_t d = state[3];
	std::uint32_t e = state[4];
	std::uint32_t f = state[5];
	std::uint32_t g = state[6];
	std::uint32_t h = state[7];

	for (std::size_t index = 0; index < 64; ++index) {
		const std::uint32_t sum1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
		const std::uint32_t choose = (e & f) ^ (~e & g);
		const std::uint32_t temp1 = h + sum1 + choose + kSha256RoundConstants[index] + schedule[index];
		const std::uint32_t sum0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
		const std::uint32_t majority = (a & b) ^ (a & c) ^ (b & c);
		const std::uint32_t temp2 = sum0 + majority;

		h = g;
		g = f;
		f = e;
		e = d + temp1;
		d = c;
		c = b;
		b = a;
		a = temp1 + temp2;
	}

	state[0] += a;
	state[1] += b;
	state[2] += c;
	state[3] += d;
	state[4] += e;
	state[5] += f;
	state[6] += g;
	state[7] += h;
}

std::array<std::uint8_t, 32> sha256(const std::vector<std::uint8_t>& input) {
	std::uint32_t state[8];
	std::copy(std::begin(kSha256Init), std::end(kSha256Init), state);

	std::size_t offset = 0;
	while (offset + 64 <= input.size()) {
		sha256_compress(input.data() + offset, state);
		offset += 64;
	}

	std::array<std::uint8_t, 128> final_blocks{};
	const std::size_t tail_len = input.size() - offset;
	if (tail_len > 0) {
		std::memcpy(final_blocks.data(), input.data() + offset, tail_len);
	}
	final_blocks[tail_len] = 0x80u;

	const std::uint64_t bit_len = static_cast<std::uint64_t>(input.size()) * 8u;
	const std::size_t length_offset = (tail_len + 1 + 8 <= 64) ? 56 : 120;
	for (std::size_t index = 0; index < 8; ++index) {
		final_blocks[length_offset + index] = static_cast<std::uint8_t>(bit_len >> ((7 - index) * 8));
	}

	sha256_compress(final_blocks.data(), state);
	if (length_offset == 120) {
		sha256_compress(final_blocks.data() + 64, state);
	}

	std::array<std::uint8_t, 32> digest{};
	for (std::size_t index = 0; index < 8; ++index) {
		store_be32(state[index], digest.data() + (index * 4));
	}
	return digest;
}

std::array<std::uint8_t, 32> double_sha256(const std::vector<std::uint8_t>& input) {
	const std::array<std::uint8_t, 32> first = sha256(input);
	const std::vector<std::uint8_t> first_bytes(first.begin(), first.end());
	return sha256(first_bytes);
}

std::vector<std::uint8_t> decode_hex_bytes(const std::string& hex, const char* field_name) {
	if ((hex.size() % 2) != 0) {
		throw std::runtime_error(std::string("invalid ") + field_name + " hex length");
	}

	const std::vector<std::uint8_t> bytes = verusminer::util::hex_to_bytes(hex);
	if (bytes.empty() && !hex.empty()) {
		throw std::runtime_error(std::string("invalid ") + field_name + " hex");
	}

	return bytes;
}

std::uint32_t parse_u32_hex(const std::string& hex) {
	const std::vector<std::uint8_t> bytes = verusminer::util::hex_to_bytes(hex);
	if (bytes.size() != 4) {
		throw std::runtime_error("expected 4-byte hex field");
	}

	return (static_cast<std::uint32_t>(bytes[0]) << 24) |
		   (static_cast<std::uint32_t>(bytes[1]) << 16) |
		   (static_cast<std::uint32_t>(bytes[2]) << 8) |
		   static_cast<std::uint32_t>(bytes[3]);
}

std::vector<std::uint8_t> reverse_copy(const std::vector<std::uint8_t>& bytes) {
	return std::vector<std::uint8_t>(bytes.rbegin(), bytes.rend());
}

std::string generate_extranonce2_hex(int extranonce2_size) {
	if (extranonce2_size < 0) {
		throw std::runtime_error("invalid extranonce2 size");
	}

	const int byte_count = extranonce2_size;

	std::vector<std::uint8_t> bytes(static_cast<std::size_t>(byte_count));
	std::random_device random_device;
	std::mt19937 generator(random_device());
	std::uniform_int_distribution<int> distribution(0, 255);
	for (std::uint8_t& byte : bytes) {
		byte = static_cast<std::uint8_t>(distribution(generator));
	}

	return verusminer::util::bytes_to_hex(bytes);
}

std::vector<std::uint8_t> compact_nbits_to_target(const std::string& nbits_hex) {
	const std::uint32_t compact = parse_u32_hex(nbits_hex);
	const std::uint32_t exponent = compact >> 24;
	const std::uint32_t mantissa = compact & 0x007fffffu;

	std::vector<std::uint8_t> target(32, 0);
	if (mantissa == 0) {
		return target;
	}

	if (exponent <= 3) {
		const std::uint32_t shifted = mantissa >> (8u * (3u - exponent));
		for (std::size_t index = 0; index < exponent; ++index) {
			target[32 - exponent + index] = static_cast<std::uint8_t>(shifted >> (8u * (exponent - 1 - index)));
		}
		return target;
	}

	const std::size_t offset = 32u - exponent;
	if (offset >= target.size()) {
		return target;
	}

	target[offset] = static_cast<std::uint8_t>((mantissa >> 16) & 0xffu);
	if (offset + 1 < target.size()) {
		target[offset + 1] = static_cast<std::uint8_t>((mantissa >> 8) & 0xffu);
	}
	if (offset + 2 < target.size()) {
		target[offset + 2] = static_cast<std::uint8_t>(mantissa & 0xffu);
	}
	return target;
}

bool hash_meets_target(const std::uint8_t hash[32], const std::vector<std::uint8_t>& target) {
	if (target.size() != 32) {
		return false;
	}

	for (std::size_t index = 0; index < 32; ++index) {
		if (hash[index] < target[index]) {
			return true;
		}
		if (hash[index] > target[index]) {
			return false;
		}
	}

	return true;
}

std::string nonce_to_hex(std::uint32_t nonce) {
	std::vector<std::uint8_t> nonce_bytes = {
		static_cast<std::uint8_t>(nonce >> 24),
		static_cast<std::uint8_t>(nonce >> 16),
		static_cast<std::uint8_t>(nonce >> 8),
		static_cast<std::uint8_t>(nonce),
	};
	return verusminer::util::bytes_to_hex(nonce_bytes);
}

}  // namespace

namespace verusminer {

Miner::Miner() : stratum_client(nullptr), stop_requested(false), hashes_done(0), configured_thread_count(0) {}

Miner::~Miner() {
	stop();
}

void Miner::attach_stratum_client(stratum::StratumClient* client) {
	stratum_client = client;
}

void Miner::set_thread_count(unsigned int threads) {
	configured_thread_count = threads;
}

void Miner::start() {}

void Miner::start(const stratum::Job& job) {
	stop();

	if (verushash::verus_hash_is_placeholder()) {
		static std::atomic<bool> warned{false};
		if (!warned.exchange(true)) {
			std::cerr << "Warning: placeholder Verus hash core active; submitted shares may be invalid." << std::endl;
		}
	}

	Work work;
	try {
		work = build_work_from_job(job);
	} catch (const std::exception& error) {
		std::cerr << "Failed to build mining work: " << error.what() << std::endl;
		return;
	}
	stop_requested.store(false);
	hashes_done.store(0);

	unsigned int thread_count = configured_thread_count;
	if (thread_count == 0) {
		thread_count = std::thread::hardware_concurrency();
	}
	if (thread_count == 0) {
		thread_count = 1;
	}

	const std::uint64_t nonce_space = static_cast<std::uint64_t>(std::numeric_limits<std::uint32_t>::max()) + 1ull;
	const std::uint64_t range_size = nonce_space / thread_count;

	mining_threads.clear();
	mining_threads.reserve(thread_count);
	for (unsigned int thread_index = 0; thread_index < thread_count; ++thread_index) {
		const std::uint64_t start_nonce = range_size * thread_index;
		const std::uint64_t end_nonce = (thread_index + 1 == thread_count) ? nonce_space : (start_nonce + range_size);

		mining_threads.emplace_back([this, work, start_nonce, end_nonce]() {
			std::uint8_t hash_out[32] = {};

			for (std::uint64_t nonce64 = start_nonce; nonce64 < end_nonce && !stop_requested.load(); ++nonce64) {
				const std::uint32_t nonce = static_cast<std::uint32_t>(nonce64);
				std::vector<std::uint8_t> header = work.header_prefix;
				store_le32(nonce, header);

				if (!verushash::verus_hash_dispatch(header.data(), header.size(), hash_out)) {
					continue;
				}

				hashes_done.fetch_add(1, std::memory_order_relaxed);
				if (!hash_meets_target(hash_out, work.target)) {
					continue;
				}

				std::cout << "FOUND SHARE" << std::endl;
				if (stratum_client != nullptr) {
					const bool submitted = stratum_client->submit_share(
						work.job_id,
						work.extranonce2,
						work.ntime,
						nonce_to_hex(nonce));
					if (!submitted) {
						std::cerr << "Share submit failed locally"
								  << " job=" << work.job_id
								  << " extranonce2_len=" << work.extranonce2.size()
								  << " ntime_len=" << work.ntime.size()
								  << '\n';
					}
				}
			}
		});
	}

	hashrate_thread = std::thread([this]() {
		using clock = std::chrono::steady_clock;
		std::uint64_t previous_hashes = 0;
		auto previous_time = clock::now();
		while (!stop_requested.load()) {
			std::this_thread::sleep_until(previous_time + std::chrono::seconds(1));
			const auto current_time = clock::now();
			const std::uint64_t current_hashes = hashes_done.load(std::memory_order_relaxed);
			const std::uint64_t delta = current_hashes - previous_hashes;
			const std::chrono::duration<double> elapsed = current_time - previous_time;
			previous_hashes = current_hashes;
			previous_time = current_time;
			const std::uint64_t hashrate =
				elapsed.count() > 0.0 ? static_cast<std::uint64_t>(delta / elapsed.count()) : 0;
			std::cout << "Hashrate: " << hashrate << " H/s" << std::endl;
		}
	});
}

Work Miner::build_work_from_job(const stratum::Job& job) {
	Work work;
	work.job_id = job.job_id;
	work.extranonce2 = generate_extranonce2_hex(job.extranonce2_size);
	work.ntime = job.ntime;

	const std::vector<std::uint8_t> coinb1_bytes = decode_hex_bytes(job.coinb1, "coinb1");
	const std::vector<std::uint8_t> extranonce1_bytes = decode_hex_bytes(job.extranonce1, "extranonce1");
	const std::vector<std::uint8_t> extranonce2_bytes = decode_hex_bytes(work.extranonce2, "extranonce2");
	const std::vector<std::uint8_t> coinb2_bytes = decode_hex_bytes(job.coinb2, "coinb2");

	std::vector<std::uint8_t> coinbase_bytes;
	coinbase_bytes.reserve(
		coinb1_bytes.size() + extranonce1_bytes.size() + extranonce2_bytes.size() + coinb2_bytes.size());
	coinbase_bytes.insert(coinbase_bytes.end(), coinb1_bytes.begin(), coinb1_bytes.end());
	coinbase_bytes.insert(coinbase_bytes.end(), extranonce1_bytes.begin(), extranonce1_bytes.end());
	coinbase_bytes.insert(coinbase_bytes.end(), extranonce2_bytes.begin(), extranonce2_bytes.end());
	coinbase_bytes.insert(coinbase_bytes.end(), coinb2_bytes.begin(), coinb2_bytes.end());

	std::array<std::uint8_t, 32> merkle_root = double_sha256(coinbase_bytes);
	for (const std::string& branch_hex : job.merkle_branch) {
		const std::vector<std::uint8_t> branch_hash = decode_hex_bytes(branch_hex, "merkle branch");
		if (branch_hash.size() != 32) {
			throw std::runtime_error("invalid merkle branch length");
		}

		std::vector<std::uint8_t> concat;
		concat.reserve(64);
		concat.insert(concat.end(), merkle_root.begin(), merkle_root.end());
		concat.insert(concat.end(), branch_hash.begin(), branch_hash.end());
		merkle_root = double_sha256(concat);
	}

	const std::vector<std::uint8_t> merkle_root_bytes(merkle_root.begin(), merkle_root.end());

	const std::vector<std::uint8_t> prevhash = util::hex_to_bytes(job.prevhash);
	const std::vector<std::uint8_t> version = util::hex_to_bytes(job.version);
	const std::vector<std::uint8_t> ntime = util::hex_to_bytes(job.ntime);
	const std::vector<std::uint8_t> nbits = util::hex_to_bytes(job.nbits);
	if (prevhash.size() != 32 || version.size() != 4 || ntime.size() != 4 || nbits.size() != 4) {
		throw std::runtime_error("invalid block header field size");
	}

	work.header_prefix.reserve(76);
	store_le32(parse_u32_hex(job.version), work.header_prefix);

	const std::vector<std::uint8_t> prevhash_le = reverse_copy(prevhash);
	work.header_prefix.insert(work.header_prefix.end(), prevhash_le.begin(), prevhash_le.end());

	const std::vector<std::uint8_t> merkle_root_le = reverse_copy(merkle_root_bytes);
	work.header_prefix.insert(work.header_prefix.end(), merkle_root_le.begin(), merkle_root_le.end());

	store_le32(parse_u32_hex(job.ntime), work.header_prefix);
	store_le32(parse_u32_hex(job.nbits), work.header_prefix);

	if (!job.share_target.empty()) {
		const std::vector<std::uint8_t> pool_target = decode_hex_bytes(job.share_target, "share target");
		if (pool_target.size() != 32) {
			throw std::runtime_error("invalid share target length");
		}
		work.target = pool_target;
	} else {
		work.target = compact_nbits_to_target(job.nbits);
	}
	return work;
}

void Miner::stop() {
	stop_requested.store(true);

	for (std::thread& worker : mining_threads) {
		if (worker.joinable()) {
			worker.join();
		}
	}
	mining_threads.clear();

	if (hashrate_thread.joinable()) {
		hashrate_thread.join();
	}
}

}  // namespace verusminer
