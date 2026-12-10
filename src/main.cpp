#include <iostream>
#include <string>
#include <string_view>
#include <vector>

#include "spk/version.hpp"

namespace {

constexpr int kExitUsage = 2;
constexpr int kExitPending = 3;

void print_usage(std::ostream& out) {
    out << "spk " << spk::kVersion << " — Silen package manager (skeleton)\n"
        << "\n"
        << "Usage:\n"
        << "  spk get PACKAGE\n"
        << "  spk rm PACKAGE\n"
        << "  spk ls [-a]\n"
        << "  spk search PACKAGE\n"
        << "  spk info PACKAGE\n"
        << "  spk sync\n"
        << "  spk update\n"
        << "  spk build\n"
        << "  spk help\n"
        << "  spk version\n";
}

int pending(std::string_view command) {
    std::cerr << "spk: '" << command
              << "' is not implemented yet (package manager skeleton)\n";
    return kExitPending;
}

int usage_error(std::string_view message) {
    std::cerr << "spk: " << message << "\n\n";
    print_usage(std::cerr);
    return kExitUsage;
}

int require_one_argument(const std::vector<std::string>& args,
                         std::string_view command) {
    if (args.size() != 1) {
        return usage_error("'" + std::string(command) + "' expects exactly one package name");
    }
    return pending(command);
}

int require_no_arguments(const std::vector<std::string>& args,
                         std::string_view command) {
    if (!args.empty()) {
        return usage_error("'" + std::string(command) + "' takes no arguments");
    }
    return pending(command);
}

int command_ls(const std::vector<std::string>& args) {
    if (args.empty()) {
        return pending("ls");
    }
    if (args.size() == 1 && args.front() == "-a") {
        return pending("ls -a");
    }
    return usage_error("'ls' accepts only the optional -a flag");
}

}  // namespace

int main(int argc, char** argv) {
    std::vector<std::string> args(argv + 1, argv + argc);

    if (args.empty()) {
        print_usage(std::cout);
        return 0;
    }

    const std::string command = args.front();
    args.erase(args.begin());

    if (command == "help" || command == "-h" || command == "--help") {
        print_usage(std::cout);
        return 0;
    }
    if (command == "version" || command == "--version") {
        std::cout << "spk " << spk::kVersion << "\n";
        return 0;
    }
    if (command == "ls") {
        return command_ls(args);
    }
    if (command == "get" || command == "rm" || command == "search" ||
        command == "info") {
        return require_one_argument(args, command);
    }
    if (command == "sync" || command == "update" || command == "build") {
        return require_no_arguments(args, command);
    }

    return usage_error("unknown command '" + command + "'");
}
