#pragma once

#ifndef NKR_NO_GRPC

#include "go/grpc_server/gen/libcore.pb.h"
#include <QString>

namespace QtGrpc {
    class Http2GrpcChannelPrivate;
}

namespace NekoRay::rpc {
    class Client {
    public:
        // gateOnMainCore (default, main daemon client): calls
        // fail fast while the main core process is not running.
        // The private Split instance client passes false: its
        // daemon has its own lifecycle (mod22: it starts at
        // program startup, before the main core's running flag
        // is even delivered, and must answer QueryStats while
        // no main profile is started).
        explicit Client(std::function<void(const QString &)> onError, const QString &target, const QString &token,
                        bool gateOnMainCore = true);

        ~Client(); // mod10: defined where channel type is complete

        void Exit();

        bool KeepAlive();

        // QString returns is error string

        QString Start(bool *rpcOK, const libcore::LoadConfigReq &request);

        QString Stop(bool *rpcOK);

        long long QueryStats(const std::string &tag, const std::string &direct);

        std::string ListConnections();

        libcore::TestResp Test(bool *rpcOK, const libcore::TestReq &request);

        libcore::UpdateResp Update(bool *rpcOK, const libcore::UpdateReq &request);

    private:
        std::function<std::unique_ptr<QtGrpc::Http2GrpcChannelPrivate>()> make_grpc_channel;
        std::unique_ptr<QtGrpc::Http2GrpcChannelPrivate> default_grpc_channel;
        std::function<void(const QString &)> onError;
    };

    inline Client *defaultClient;
} // namespace NekoRay::rpc
#endif
