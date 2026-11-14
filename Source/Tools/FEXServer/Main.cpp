// SPDX-License-Identifier: MIT
#include "ArgumentLoader.h"
#include "Logger.h"
#include "PipeScanner.h"
#include "PortabilityInfo.h"
#include "ProcessPipe.h"
#include "SquashFS.h"
#include "Common/ArgumentLoader.h"
#include "Common/Config.h"
#include "Common/FEXServerClient.h"

#include <fmt/color.h>

#include <chrono>
#include <charconv>
#include <cerrno>
#include <climits>
#include <cstdio>
#include <cstdlib>
#include <ctime>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <filesystem>
#include <iterator>
#include <mutex>
#include <optional>
#include <poll.h>
#if defined(ARCHITECTURE_wasm64)
#include <spawn.h>
#endif
#include <sys/prctl.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <termios.h>
#include <thread>
#include <unistd.h>
#include <vector>

#if defined(ARCHITECTURE_wasm64)
extern char** environ;
#endif

static timespec StartTime {};

// Set an empty style to disable coloring when FEXServer output is e.g. piped to a file
static std::optional<fmt::text_style> DisableColors = isatty(STDOUT_FILENO) ? std::nullopt : std::optional {fmt::text_style {}};

namespace Logging {
static void MsgHandler(LogMan::DebugLevels Level, const char* Message) {
  const auto Output = fmt::format("{} {}\n", fmt::styled(LogMan::DebugLevelStr(Level), DisableColors.value_or(DebugLevelStyle(Level))), Message);
  write(STDOUT_FILENO, Output.c_str(), Output.size());
}

static void AssertHandler(const char* Message) {
  return MsgHandler(LogMan::ASSERT, Message);
}

void ClientMsgHandler(int FD, FEXServerClient::Logging::PacketMsg* const Msg, const char* MsgStr) {
  if (!StartTime.tv_sec && !StartTime.tv_nsec) {
    StartTime = Msg->Header.Timestamp;
  }
  auto seconds = Msg->Header.Timestamp.tv_sec - StartTime.tv_sec - (Msg->Header.Timestamp.tv_nsec < StartTime.tv_nsec);
  auto nanos = (1'000'000'000 + Msg->Header.Timestamp.tv_nsec - StartTime.tv_nsec) % 1'000'000'000;
  char Metadata[128];
  auto Cursor =
    fmt::format_to(&Metadata[0], DisableColors.value_or(LogMan::DebugLevelStyle(Msg->Level)), "{}", LogMan::DebugLevelStr(Msg->Level));
  Cursor = fmt::format_to(Cursor, DisableColors.value_or(fmt::fg(fmt::color::light_gray)), " {}|{} ", Msg->Header.PID, Msg->Header.TID);
  Cursor = fmt::format_to(Cursor, DisableColors.value_or(fmt::fg(fmt::color::gray)), "{}.{:03}", seconds, nanos / 1000000);
  *Cursor = 0;
  auto Output = fmt::format("{} {}\n", Metadata, MsgStr);
  write(STDERR_FILENO, Output.c_str(), Output.size());
}
} // namespace Logging

namespace {
void ActionHandler(int sig, siginfo_t* info, void* context) {
  // TODO: Fix this
  if (sig == SIGINT) {
    // Someone trying to kill us. Shutdown.
    ProcessPipe::Shutdown();

    // Clear "^C" string that most terminals print when pressing Ctrl+C.
    fprintf(stderr, "\r");
    return;
  }
  _exit(1);
}

static void ActionIgnore(int sig, siginfo_t* info, void* context) {}

static void SetupSignals() {
  // Setup our signal handlers now so we can capture some events
  struct sigaction act {};
  act.sa_sigaction = ActionHandler;
  act.sa_flags = SA_SIGINFO;

  // SIGTERM if something is trying to terminate us
  sigaction(SIGTERM, &act, nullptr);
  // SIGINT if something is trying to terminate us
  sigaction(SIGINT, &act, nullptr);

  // SIGUSR1 just to interrupt syscalls
  act.sa_sigaction = ActionIgnore;
  sigaction(SIGUSR1, &act, nullptr);

  // Ignore SIGPIPE, we will be checking for pipe closure which could send this signal
  signal(SIGPIPE, SIG_IGN);
  // Reset SIGCHLD which is likely SIG_IGN if FEX started the server.
  // We now wait for child processes with waitpid, newer libfuse also requires SIGCHLD to not be ignored by child processes.
  signal(SIGCHLD, SIG_DFL);
}

#if defined(ARCHITECTURE_wasm64)
constexpr char DetachedServerEnvName[] = "__FEX_WASM_DETACHED_SERVER";

struct InheritedDescriptor {
  int FD {-1};
  int Flags {};
};

static bool SetCloseOnExec(int FD, bool Enabled) {
  int Flags = fcntl(FD, F_GETFD);
  if (Flags == -1) {
    // Keep the prior behavior for an invalid optional descriptor: the server
    // will encounter it later in the same way it did before the re-exec path.
    return errno == EBADF;
  }

  const int UpdatedFlags = Enabled ? Flags | FD_CLOEXEC : Flags & ~FD_CLOEXEC;
  return UpdatedFlags == Flags || fcntl(FD, F_SETFD, UpdatedFlags) != -1;
}

static bool RestoreDescriptorFlags(int FD, int OriginalFlags) {
  return fcntl(FD, F_SETFD, OriginalFlags) != -1;
}

static bool ParseDetachedServerMarker(const char* Value, bool& HasWatchFD, int& WatchFD, int& WatchFlags) {
  HasWatchFD = false;
  WatchFD = -1;
  WatchFlags = 0;
  if (std::strcmp(Value, "1") == 0) {
    return true;
  }

  if (Value[0] != '1' || Value[1] != ':') {
    return false;
  }

  const char* FDStart = Value + 2;
  const char* FDEnd = std::strchr(FDStart, ':');
  if (FDEnd == nullptr) {
    return false;
  }

  int ParsedFD {};
  const auto FDParse = std::from_chars(FDStart, FDEnd, ParsedFD, 10);
  const char* FlagsStart = FDEnd + 1;
  const char* FlagsEnd = FlagsStart + std::strlen(FlagsStart);
  int ParsedFlags {};
  const auto FlagsParse = std::from_chars(FlagsStart, FlagsEnd, ParsedFlags, 10);
  if (FDParse.ec != std::errc {} || FDParse.ptr != FDEnd || FlagsParse.ec != std::errc {} || FlagsParse.ptr != FlagsEnd || ParsedFD < 0 ||
      ParsedFlags < -1 || (ParsedFlags != -1 && (ParsedFlags & ~FD_CLOEXEC) != 0)) {
    return false;
  }

  HasWatchFD = true;
  WatchFD = static_cast<int>(ParsedFD);
  WatchFlags = static_cast<int>(ParsedFlags);
  return true;
}

static bool DeparentSelf(char** argv, char** const envp, const FEXServer::Config::FEXServerOptions& Options) {
  auto SystemdEnv = getenv("INVOCATION_ID");
  if (SystemdEnv) {
    // If FEXServer was launched through systemd then don't deparent, otherwise systemd kills the entire server.
    return true;
  }

  if (const char* Marker = getenv(DetachedServerEnvName); Marker != nullptr && Marker[0] == '1' &&
      (Marker[1] == '\0' || Marker[1] == ':')) {
    bool HasWatchFD {};
    int WatchFD {};
    int WatchFlags {};
    if (!ParseDetachedServerMarker(Marker, HasWatchFD, WatchFD, WatchFlags) ||
        (HasWatchFD != (Options.WatchFD >= 0)) || (HasWatchFD && Options.WatchFD != WatchFD)) {
      unsetenv(DetachedServerEnvName);
      errno = EINVAL;
      perror("FEXServer: invalid detached-server marker");
      return false;
    }

    // Remove the one-shot marker before the re-executed server can spawn any
    // later children. Options::Load has already restored the wait pipe's
    // close-on-exec behavior; the watch descriptor's original flag is carried
    // only after validating it against the parsed option.
    if (unsetenv(DetachedServerEnvName) == -1) {
      perror("FEXServer: unset detached-server marker");
      return false;
    }
    if (HasWatchFD) {
      if (WatchFlags == -1) {
        errno = 0;
        if (fcntl(WatchFD, F_GETFD) != -1 || errno != EBADF) {
          errno = EINVAL;
          perror("FEXServer: validate invalid watch descriptor");
          return false;
        }
      } else if (!RestoreDescriptorFlags(WatchFD, WatchFlags)) {
        perror("FEXServer: restore watch descriptor flags");
        return false;
      }
    }
    if (Options.WaitPipe >= 0 && !SetCloseOnExec(Options.WaitPipe, true)) {
      perror("FEXServer: restore wait-pipe close-on-exec flag");
      return false;
    }
    return true;
  }

  // Keep the incoming handshake descriptors across the internal exec. The
  // child reparses Options and restores the wait pipe's FD_CLOEXEC bit; the
  // watch FD's original bit is restored from the validated one-shot marker.
  InheritedDescriptor Descriptors[2] {};
  size_t DescriptorCount {};
  const int IncomingDescriptors[] {Options.WaitPipe, Options.WatchFD};
  for (int FD : IncomingDescriptors) {
    if (FD < 0) {
      continue;
    }
    bool AlreadyRecorded = false;
    for (size_t Index = 0; Index < DescriptorCount; ++Index) {
      AlreadyRecorded |= Descriptors[Index].FD == FD;
    }
    if (AlreadyRecorded) {
      continue;
    }

    int Flags = fcntl(FD, F_GETFD);
    if (Flags == -1) {
      if (errno == EBADF) {
        continue;
      }
      perror("FEXServer: inspect handshake descriptor flags");
      return false;
    }
    Descriptors[DescriptorCount++] = {FD, Flags};
  }

  int OriginalWatchFlags = -1;
  for (size_t Index = 0; Index < DescriptorCount; ++Index) {
    if (Descriptors[Index].FD == Options.WatchFD) {
      OriginalWatchFlags = Descriptors[Index].Flags;
      break;
    }
  }

  char DetachedMarker[64] {};
  if (Options.WatchFD >= 0) {
    std::snprintf(DetachedMarker, sizeof(DetachedMarker), "%s=1:%d:%d", DetachedServerEnvName, Options.WatchFD, OriginalWatchFlags);
  } else {
    std::snprintf(DetachedMarker, sizeof(DetachedMarker), "%s=1", DetachedServerEnvName);
  }

  std::vector<char*> ChildEnvironment;
  for (char** Entry = envp; Entry != nullptr && *Entry != nullptr; ++Entry) {
    const size_t NameLength = sizeof(DetachedServerEnvName) - 1;
    if (std::strncmp(*Entry, DetachedServerEnvName, NameLength) == 0 && (*Entry)[NameLength] == '=') {
      continue;
    }
    ChildEnvironment.emplace_back(*Entry);
  }
  ChildEnvironment.emplace_back(DetachedMarker);
  ChildEnvironment.emplace_back(nullptr);

  char ExecutablePath[4096] {};
  const char* SpawnPath = argv != nullptr ? argv[0] : nullptr;
  const ssize_t ExecutablePathSize = readlink("/proc/self/exe", ExecutablePath, sizeof(ExecutablePath) - 1);
  if (ExecutablePathSize > 0 && static_cast<size_t>(ExecutablePathSize) < sizeof(ExecutablePath) - 1) {
    ExecutablePath[ExecutablePathSize] = '\0';
    SpawnPath = ExecutablePath;
  }
  if (SpawnPath == nullptr || *SpawnPath == '\0') {
    errno = ENOENT;
    perror("FEXServer: resolve executable for detached re-exec");
    return false;
  }

  // Clear close-on-exec only in the spawned child. This preserves the parent
  // descriptors during concurrent execs in other threads.
  posix_spawn_file_actions_t SpawnActions;
  int SpawnSetupError = posix_spawn_file_actions_init(&SpawnActions);
  if (SpawnSetupError != 0) {
    errno = SpawnSetupError;
    perror("FEXServer: initialize spawn file actions");
    return false;
  }

  for (size_t Index = 0; Index < DescriptorCount; ++Index) {
    SpawnSetupError = posix_spawn_file_actions_adddup2(&SpawnActions, Descriptors[Index].FD, Descriptors[Index].FD);
    if (SpawnSetupError != 0) {
      const int DestroyError = posix_spawn_file_actions_destroy(&SpawnActions);
      if (DestroyError != 0) {
        errno = DestroyError;
        perror("FEXServer: destroy spawn file actions");
      }
      errno = SpawnSetupError;
      perror("FEXServer: preserve handshake descriptor for re-exec");
      return false;
    }
  }

  pid_t PID {};
  const int SpawnError = posix_spawnp(&PID, SpawnPath, &SpawnActions, nullptr, argv, ChildEnvironment.data());
  const int DestroyError = posix_spawn_file_actions_destroy(&SpawnActions);
  if (DestroyError != 0) {
    errno = DestroyError;
    perror("FEXServer: destroy spawn file actions");
  }
  if (SpawnError != 0) {
    errno = SpawnError;
    perror("FEXServer: re-exec detached server");
    return false;
  }

  // The new process re-enters main and completes the normal server startup.
  _exit(0);
}
#else
/**
 * @brief Deparents itself by forking and terminating the parent process.
 */
static void DeparentSelf() {
  auto SystemdEnv = getenv("INVOCATION_ID");
  if (SystemdEnv) {
    // If FEXServer was launched through systemd then don't deparent, otherwise systemd kills the entire server.
    return;
  }

  pid_t pid = fork();

  if (pid != 0) {
    // Parent is leaving to force this process to deparent itself
    // This lets this process become the child of whatever the reaper parent is
    _exit(0);
  }
}
#endif
} // namespace

int main(int argc, char** argv, char** const envp) {
  auto Options = FEXServer::Config::Load(argc, argv);

  SetupSignals();

  if (Options.Foreground) {
    LogMan::Throw::InstallHandler(Logging::AssertHandler);
    LogMan::Msg::InstallHandler(Logging::MsgHandler);
  }

  if (!Options.Foreground) {
#if defined(ARCHITECTURE_wasm64)
    if (!DeparentSelf(argv, envp, Options)) {
      return EXIT_FAILURE;
    }
#else
    DeparentSelf();
#endif
  }

  char** ConfigEnvironment = envp;
#if defined(ARCHITECTURE_wasm64)
  // unsetenv may replace the environment pointer array while consuming the
  // re-exec marker, so use the updated POSIX environment for configuration.
  ConfigEnvironment = environ;
#endif
  FEX::Config::LoadConfig({}, ConfigEnvironment, FEX::ReadPortabilityInformation());

  // Reload the meta layer
  FEXCore::Config::ReloadMetaLayer();

  if (Options.Wait) {
    int ServerPipe = FEXServerClient::ConnectToServer();
    if (ServerPipe != -1) {
      int FEXServerPID = FEXServerClient::RequestPIDFD(ServerPipe);
      close(ServerPipe);
      if (FEXServerPID != -1) {
        LogMan::Msg::IFmt("[FEXServer] Waiting for FEXServer to close");
        // We can't use waitid (P_PIDFD) here because the active FEXServer isn't a child of this process.
        // Use poll instead which will return once the pidfd closes.
        pollfd PollFD;
        PollFD.fd = FEXServerPID;
        PollFD.events = POLLIN | POLLOUT | POLLRDHUP | POLLERR | POLLHUP | POLLNVAL;

        // Wait for a result on the pipe that isn't EINTR
        while (poll(&PollFD, 1, -1) == -1 && errno == EINTR)
          ;

        LogMan::Msg::IFmt("[FEXServer] FEXServer shutdown");
      }
      PipeScanner::ClosePipes();
    }
    return 0;
  }

  if (Options.Kill) {
    int ServerPipe = FEXServerClient::ConnectToServer();

    if (ServerPipe != -1) {
      FEXServerClient::RequestServerKill(ServerPipe);
      LogMan::Msg::DFmt("[FEXServer] Sent kill packet");
      PipeScanner::ClosePipes();
    }
    return 0;
  }

  if (!ProcessPipe::InitializeServerPipe()) {
    // Someone else already owns the FEXServer pipe
    PipeScanner::ClosePipes();
    return -1;
  }

  // Steam doesn't get to connect to global sockets.
#ifndef FEX_STEAM_SUPPORT
  if (!ProcessPipe::InitializeServerSocket(true)) {
    // Couldn't create server socket for some reason
    PipeScanner::ClosePipes();
    return -1;
  }
#endif

  if (!ProcessPipe::InitializeServerSocket(false)) {
    // Couldn't create server socket for some reason
    PipeScanner::ClosePipes();
    return -1;
  }

  // Switch this process over to a new session id
  // Probably not required but allows this to become the process group leader of its session
  ::setsid();

  // Set process as a subreaper so subprocesses can't escape
  if (::prctl(PR_SET_CHILD_SUBREAPER, 1) == -1) [[unlikely]] {
    // If subreaper failed then squashfuse/erofsfuse can escape, which isn't fatal.
    LogMan::Msg::DFmt("[FEXServer] Couldn't set subreaper.");
  }

  bool EnableLoggingThread = Options.Foreground;
#ifndef FEX_STEAM_SUPPORT
  // If running with Steam support then always enable the logging thread.
  EnableLoggingThread = true;
#endif

  if (EnableLoggingThread) {
    // Only start a log thread if we are in the foreground.
    // Prevents FEX from trying to log to nothing.
    Logger::StartLogThread();
  }

  if (!SquashFS::InitializeSquashFS()) {
    LogMan::Msg::DFmt("[FEXServer] Couldn't mount squashfs");
    return -1;
  }

  // Close the pipes we found at the start
  // This will let FEX know we are ready
  PipeScanner::ClosePipes();

  ProcessPipe::SetConfiguration(Options.Foreground, Options.PersistentTimeout ?: 1);

  // Actually spin up the request thread.
  // Any applications that were waiting for the socket to accept will then go through here.
  ProcessPipe::WaitForRequests();

  SquashFS::UnmountRootFS();

  Logger::Shutdown();

  return 0;
}
