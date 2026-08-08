#pragma once

#include <string>

namespace verusminer {
namespace rpc {

class RpcClient {
public:
    RpcClient();
    void set_endpoint(const std::string& url);
    void call(const std::string& method);
};

}  // namespace rpc
}  // namespace verusminer
