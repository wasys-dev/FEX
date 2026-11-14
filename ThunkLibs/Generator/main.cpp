#include "clang/Tooling/Tooling.h"
#include "clang/Tooling/CompilationDatabase.h"

#include "llvm/Support/Signals.h"

#include <fstream>
#include <iostream>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "interface.h"

using namespace clang::tooling;

void print_usage(const char* program_name) {
  std::cerr << "Usage: " << program_name << " <filename> <libname> <gen_target> <output_filename> <x86_rootfs> "
            << "[-for-32bit-guest] [--host-clang-args-file=<path>] [--wasm-errno-abi-v1] -- <clang_flags>\n";
}

int main(int argc, char* const argv[]) {
  llvm::sys::PrintStackTraceOnErrorSignal(argv[0]);

  if (argc < 6) {
    print_usage(argv[0]);
    return EXIT_FAILURE;
  }

  // Parse compile flags after "--" (this updates argc to the index of the "--" separator)
  std::string error;
  auto compile_db = FixedCompilationDatabase::loadFromCommandLine(argc, argv, error);
  if (!compile_db) {
    print_usage(argv[0]);
    std::cerr << "\nError: " << error << "\n";
    return EXIT_FAILURE;
  }

  // Process generator options before the "--" separator. Host-only parser
  // flags are loaded separately so they cannot affect the guest layout pass.
  bool is_32bit_guest {};
  bool wasm_errno_abi_v1 {};
  std::optional<std::string> host_clang_args_file;
  for (int i = 6; i < argc; ++i) {
    std::string_view option {argv[i]};
    if (option == "-for-32bit-guest") {
      if (is_32bit_guest) {
        std::cerr << "Duplicate -for-32bit-guest option\n";
        return EXIT_FAILURE;
      }
      is_32bit_guest = true;
    } else if (option.starts_with("--host-clang-args-file=")) {
      if (host_clang_args_file) {
        std::cerr << "Duplicate --host-clang-args-file option\n";
        return EXIT_FAILURE;
      }
      auto path = option.substr(std::string_view {"--host-clang-args-file="}.size());
      if (path.empty()) {
        std::cerr << "--host-clang-args-file requires a path\n";
        return EXIT_FAILURE;
      }
      host_clang_args_file = std::string {path};
    } else if (option == "--wasm-errno-abi-v1") {
      if (wasm_errno_abi_v1) {
        std::cerr << "Duplicate --wasm-errno-abi-v1 option\n";
        return EXIT_FAILURE;
      }
      wasm_errno_abi_v1 = true;
    } else {
      print_usage(argv[0]);
      std::cerr << "\nUnknown thunkgen option: " << option << "\n";
      return EXIT_FAILURE;
    }
  }

  std::vector<std::string> host_clang_args;
  if (host_clang_args_file) {
    std::ifstream args_file {*host_clang_args_file};
    if (!args_file) {
      std::cerr << "Unable to open host clang args file: " << *host_clang_args_file << "\n";
      return EXIT_FAILURE;
    }

    std::string arg;
    while (std::getline(args_file, arg)) {
      if (!arg.empty() && arg.back() == '\r') {
        arg.pop_back();
      }
      if (!arg.empty()) {
        host_clang_args.push_back(std::move(arg));
      }
    }
    if (args_file.bad()) {
      std::cerr << "Unable to read host clang args file: " << *host_clang_args_file << "\n";
      return EXIT_FAILURE;
    }
  }

  char* const* arg = argv + 1;
  const auto filename = *arg++;
  const std::string libname = *arg++;
  const std::string target_abi = *arg++;
  const std::string output_filename = *arg++;
  const std::string x86_rootfs = *arg++;

  OutputFilenames output_filenames;
  if (target_abi == "-host") {
    output_filenames.host = std::move(output_filename);
  } else if (target_abi == "-guest") {
    output_filenames.guest = std::move(output_filename);
  } else {
    std::cerr << "Unrecognized generator target ABI \"" << target_abi << "\"\n";
    return EXIT_FAILURE;
  }

  ClangTool Tool(*compile_db, {filename});
  if (CLANG_RESOURCE_DIR[0] != 0) {
    auto set_resource_directory = [](const clang::tooling::CommandLineArguments& Args, clang::StringRef) {
      clang::tooling::CommandLineArguments AdjustedArgs = Args;
      AdjustedArgs.push_back(std::string {"-resource-dir="} + CLANG_RESOURCE_DIR);
      return AdjustedArgs;
    };
    Tool.appendArgumentsAdjuster(set_resource_directory);
  }

  ClangTool GuestTool = Tool;

  auto append_x86_rootfs_includes = [&x86_rootfs](clang::tooling::CommandLineArguments& Args, const char* triple) {
    if (x86_rootfs == "/") {
      return;
    }

    Args.push_back("--sysroot");
    Args.push_back(x86_rootfs);

    // The dev rootfs is only really needed for the standard library.
    // Other libraries generally don't have platform specific headers.
    Args.push_back("-idirafter");
    Args.push_back("/usr/include/");
  };

  // Analyse data layout for guest ABI
  GuestTool.appendArgumentsAdjuster([&](const clang::tooling::CommandLineArguments& Args, clang::StringRef) {
    clang::tooling::CommandLineArguments AdjustedArgs = Args;
    const char* platform = is_32bit_guest ? "i686-linux-gnu" : "x86_64-linux-gnu";
    if (is_32bit_guest) {
      AdjustedArgs.push_back("-m32");
      AdjustedArgs.push_back("-DIS_32BIT_THUNK");
    }
    AdjustedArgs.push_back("-DGUEST_THUNK_LIBRARY");
    AdjustedArgs.push_back(std::string {"--target="} + platform);

    append_x86_rootfs_includes(AdjustedArgs, platform);

    return AdjustedArgs;
  });
  auto data_layout_analysis_factory = std::make_unique<AnalyzeDataLayoutActionFactory>();
  const int guest_layout_status = GuestTool.run(data_layout_analysis_factory.get());
  if (guest_layout_status != 0) {
    return guest_layout_status;
  }
  auto& data_layout = data_layout_analysis_factory->GetDataLayout();

  // Run generator for target ABI
  if (!host_clang_args.empty()) {
    Tool.appendArgumentsAdjuster([&host_clang_args](const clang::tooling::CommandLineArguments& Args, clang::StringRef) {
      clang::tooling::CommandLineArguments AdjustedArgs = Args;
      AdjustedArgs.insert(AdjustedArgs.end(), host_clang_args.begin(), host_clang_args.end());
      return AdjustedArgs;
    });
  }
  Tool.appendArgumentsAdjuster([&](const clang::tooling::CommandLineArguments& Args, clang::StringRef) {
    clang::tooling::CommandLineArguments AdjustedArgs = Args;
    AdjustedArgs.push_back("-DIS_HOST_THUNKGEN_PASS");
    if (target_abi == "-guest") {
      const char* platform = is_32bit_guest ? "i686-linux-gnu" : "x86_64-linux-gnu";
      append_x86_rootfs_includes(AdjustedArgs, platform);
    }

    return AdjustedArgs;
  });
  return Tool.run(std::make_unique<GenerateThunkLibsActionFactory>(std::move(libname), std::move(output_filenames), data_layout,
                                                                   wasm_errno_abi_v1).get());
}
