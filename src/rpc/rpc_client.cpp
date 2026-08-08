#include "rpc/rpc_client.h"

namespace verusminer {
namespace rpc {

RpcClient::RpcClient() {}

void RpcClient::set_endpoint(const std::string& url) {
    (void)url;
}

void RpcClient::call(const std::string& method) {
    (void)method;
}

}  // namespace rpc
}  // namespace verusminer
