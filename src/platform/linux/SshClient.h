#pragma once

#include <tailgate/Status.h>
#include <tailgate/cli/Arguments.h>
#include <tailgate/ssh/SshSession.h>

namespace tailgate::linux_frontend
{

[[nodiscard]] int RunSshClientOnFd(int socketFd,
                                   int inputFd,
                                   int outputFd,
                                   int errorFd,
                                   const ssh::SshClientOptions& options);

[[nodiscard]] int RunSshClient(const tailgate::Status& status, const cli::SshOptions& options);

} // namespace tailgate::linux_frontend
