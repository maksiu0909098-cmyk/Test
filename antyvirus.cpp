#include <algorithm>
#include <cctype>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <regex>
#include <string>
#include <system_error>
#include <vector>

namespace fs = std::filesystem;

struct Rule {
    std::regex pattern;
    std::string name;
    int severity; // 3 = CRITICAL, 2 = HIGH, 1 = MEDIUM
};

struct Finding {
    fs::path file;
    std::size_t line;
    int severity;
    std::string indicators;
    std::string code;
};

struct ScanStats {
    std::size_t files = 0;
    std::size_t lines = 0;
    std::size_t skipped = 0;
};

struct Options {
    bool color = true;
    std::string csvPath;
};

static const char* RESET   = "\033[0m";
static const char* BOLD    = "\033[1m";
static const char* MUTED   = "\033[38;2;130;145;165m";
static const char* CYAN    = "\033[38;2;62;210;200m";
static const char* BLUE    = "\033[38;2;105;160;255m";
static const char* GREEN   = "\033[38;2;95;210;145m";
static const char* YELLOW  = "\033[38;2;255;195;85m";
static const char* RED     = "\033[38;2;255;95;110m";
static const char* PURPLE  = "\033[38;2;190;135;255m";

std::string lower(std::string value) {
    std::transform(value.begin(), value.end(), value.begin(), [](unsigned char c) {
        return static_cast<char>(std::tolower(c));
    });
    return value;
}

std::string trim(std::string value) {
    const auto first = value.find_first_not_of(" \t\r\n");
    if (first == std::string::npos) return {};
    const auto last = value.find_last_not_of(" \t\r\n");
    return value.substr(first, last - first + 1);
}

std::string shorten(std::string value, std::size_t maxLength = 180) {
    value = trim(std::move(value));
    if (value.size() > maxLength) {
        value = value.substr(0, maxLength - 3) + "...";
    }
    return value;
}

std::string severityName(int severity) {
    if (severity >= 3) return "CRITICAL";
    if (severity == 2) return "HIGH";
    return "MEDIUM";
}

const char* severityColor(int severity, bool color) {
    if (!color) return "";
    if (severity >= 3) return RED;
    if (severity == 2) return YELLOW;
    return PURPLE;
}

std::string csvEscape(const std::string& value) {
    std::string out = "\"";
    for (char c : value) {
        if (c == '"') out += "\"\"";
        else out += c;
    }
    out += '"';
    return out;
}

std::vector<Rule> makeRules() {
    const auto icase = std::regex_constants::ECMAScript | std::regex_constants::icase;
    return {
        {std::regex(R"(\b(system|exec|shell_exec|passthru|proc_open|popen)\s*\()", icase),
         "PHP command execution function", 3},
        {std::regex(R"(\b(powershell|pwsh)(\.exe)?\b)", icase),
         "PowerShell invocation/reference", 3},
        {std::regex(R"(\bWScript\.Shell\b)", icase),
         "Windows Script Host shell object", 3},
        {std::regex(R"(-encodedcommand\b|-enc\b|-noprofile\b|-nop\b|-windowstyle\s+hidden\b|-w\s+hidden\b|-executionpolicy\s+bypass\b)", icase),
         "PowerShell stealth/encoded option", 2},
        {std::regex(R"(\bcmd\.exe\b.*(?:/c\b|/k\b))", icase),
         "Windows command prompt execution", 2},
        {std::regex(R"(\b(?:bash|sh|zsh)\b.*(?:-c\b))", icase),
         "Unix shell command execution", 2},
        {std::regex(R"(\b(eval|assert)\s*\()", icase),
         "Dynamic PHP code evaluation", 2},
        {std::regex(R"(\b(base64_decode|gzinflate|gzuncompress|str_rot13)\s*\()", icase),
         "Possible code/payload obfuscation", 1}
    };
}

bool hasPhpBackticks(const std::string& line) {
    // PHP executes a shell command when a command is enclosed in backticks.
    const auto first = line.find('`');
    return first != std::string::npos && line.find('`', first + 1) != std::string::npos;
}

bool hasRequestInput(const std::string& line) {
    static const std::regex requestPattern(
        R"(\$_(GET|POST|REQUEST|COOKIE)\b)",
        std::regex_constants::ECMAScript | std::regex_constants::icase);
    return std::regex_search(line, requestPattern);
}

void addFinding(std::vector<Finding>& findings, const fs::path& file,
                std::size_t lineNumber, int severity,
                const std::vector<std::string>& indicators,
                const std::string& sourceLine) {
    std::string joined;
    for (std::size_t i = 0; i < indicators.size(); ++i) {
        if (i) joined += "; ";
        joined += indicators[i];
    }
    findings.push_back({file, lineNumber, severity, joined, shorten(sourceLine)});
}

void scanFile(const fs::path& file, const std::vector<Rule>& rules,
              std::vector<Finding>& findings, ScanStats& stats) {
    std::ifstream input(file);
    if (!input) {
        ++stats.skipped;
        return;
    }

    ++stats.files;
    std::string line;
    std::size_t lineNumber = 0;

    while (std::getline(input, line)) {
        ++lineNumber;
        ++stats.lines;

        int highestSeverity = 0;
        std::vector<std::string> indicators;

        for (const auto& rule : rules) {
            if (std::regex_search(line, rule.pattern)) {
                highestSeverity = std::max(highestSeverity, rule.severity);
                indicators.push_back(rule.name);
            }
        }

        if (hasPhpBackticks(line)) {
            highestSeverity = std::max(highestSeverity, 3);
            indicators.push_back("PHP backtick shell execution");
        }

        // Raise the risk when request-controlled data is used on the same line
        // as a shell/code execution indicator. This remains a heuristic.
        if (highestSeverity >= 2 && hasRequestInput(line)) {
            highestSeverity = 3;
            indicators.push_back("Request input on same line as execution indicator");
        }

        if (highestSeverity > 0) {
            addFinding(findings, file, lineNumber, highestSeverity, indicators, line);
        }
    }

    if (input.bad()) ++stats.skipped;
}

void scanDirectory(const fs::path& root, const std::vector<Rule>& rules,
                   std::vector<Finding>& findings, ScanStats& stats) {
    std::error_code ec;
    fs::recursive_directory_iterator it(root, fs::directory_options::skip_permission_denied, ec);
    const fs::recursive_directory_iterator end;

    if (ec) {
        std::cerr << "Nie mozna otworzyc katalogu: " << ec.message() << '\n';
        return;
    }

    while (it != end) {
        const fs::directory_entry entry = *it;
        std::error_code statusError;

        // Do not follow directory symlinks; this avoids loops and escaping the selected tree.
        if (entry.is_symlink(statusError)) {
            if (entry.is_directory(statusError)) it.disable_recursion_pending();
        } else if (entry.is_regular_file(statusError)) {
            const std::string extension = lower(entry.path().extension().string());
            if (extension == ".php") {
                scanFile(entry.path(), rules, findings, stats);
            }
        }

        it.increment(ec);
        if (ec) ec.clear();
    }
}

bool writeCsv(const std::string& path, const std::vector<Finding>& findings) {
    std::ofstream out(path);
    if (!out) return false;

    out << "severity,file,line,indicators,code\n";
    for (const auto& f : findings) {
        out << csvEscape(severityName(f.severity)) << ','
            << csvEscape(f.file.string()) << ','
            << f.line << ','
            << csvEscape(f.indicators) << ','
            << csvEscape(f.code) << '\n';
    }
    return static_cast<bool>(out);
}

void printBanner(bool color) {
    const char* c = color ? CYAN : "";
    const char* b = color ? BOLD : "";
    const char* r = color ? RESET : "";
    std::cout << c << b;
    std::cout << "  _   _ _       _     _              _     _     _   \n";
    std::cout << " | \\ | (_) __ _| |__ | |_      ____ _| |_  | |__ | |_\n";
    std::cout << " |  \\| | |/ _` | '_ \\| __|____|_  /| __| | '_ \\| __|\n";
    std::cout << " | |\\  | | (_| | | | | ||_____|/ / | |_  | | | | |_ \n";
    std::cout << " |_| \\_|_|\\__, |_| |_|\\__|   /___| \\__| |_| |_|\\__|\n";
    std::cout << "             |___/       PHP THREAT INSPECTOR  |\n";
    std::cout << r << (color ? MUTED : "")
              << "  Static scanner | C++17 | No Qt / no external dependencies\n\n"
              << r;
}

void printHelp(const char* exe) {
    std::cout << "Uzycie:\n"
              << "  " << exe << " <katalog_htdocs> [--csv raport.csv] [--no-color]\n\n"
              << "Przyklad:\n"
              << "  " << exe << " ./htdocs --csv nightwatch-report.csv\n\n"
              << "Program skanuje pliki .php statycznie. Nie uruchamia znalezionego kodu.\n";
}

int main(int argc, char* argv[]) {
    Options options;
    std::string rootPath;

    for (int i = 1; i < argc; ++i) {
        const std::string arg = argv[i];
        if (arg == "--help" || arg == "-h") {
            printHelp(argv[0]);
            return 0;
        } else if (arg == "--no-color") {
            options.color = false;
        } else if (arg == "--csv") {
            if (i + 1 >= argc) {
                std::cerr << "Brakuje nazwy pliku po --csv.\n";
                return 2;
            }
            options.csvPath = argv[++i];
        } else if (!arg.empty() && arg[0] == '-') {
            std::cerr << "Nieznana opcja: " << arg << "\n";
            printHelp(argv[0]);
            return 2;
        } else if (rootPath.empty()) {
            rootPath = arg;
        } else {
            std::cerr << "Podano wiecej niz jeden katalog.\n";
            return 2;
        }
    }

    printBanner(options.color);

    if (rootPath.empty()) {
        std::cout << (options.color ? BLUE : "") << "Katalog do przeskanowania (np. ./htdocs): "
                  << (options.color ? RESET : "");
        std::getline(std::cin, rootPath);
    }

    rootPath = trim(rootPath);
    if (rootPath.empty()) {
        std::cerr << "Nie podano katalogu.\n";
        return 2;
    }

    std::error_code ec;
    const fs::path root = fs::weakly_canonical(fs::path(rootPath), ec);
    if (ec || !fs::exists(root) || !fs::is_directory(root)) {
        std::cerr << "Sciezka nie istnieje albo nie jest katalogiem: " << rootPath << '\n';
        return 2;
    }

    std::cout << (options.color ? MUTED : "") << "Target: " << root.string() << '\n'
              << "Status: scanning PHP files...\n\n" << (options.color ? RESET : "");

    const auto rules = makeRules();
    std::vector<Finding> findings;
    ScanStats stats;
    scanDirectory(root, rules, findings, stats);

    std::sort(findings.begin(), findings.end(), [](const Finding& a, const Finding& b) {
        if (a.severity != b.severity) return a.severity > b.severity;
        if (a.file != b.file) return a.file.string() < b.file.string();
        return a.line < b.line;
    });

    std::size_t critical = 0, high = 0, medium = 0;
    for (const auto& f : findings) {
        if (f.severity >= 3) ++critical;
        else if (f.severity == 2) ++high;
        else ++medium;
    }

    const char* separatorColor = options.color ? MUTED : "";
    std::cout << separatorColor << "-------------------------------------------------------------------------------\n";
    std::cout << (options.color ? RESET : "");
    std::cout << (options.color ? BOLD : "") << " SCAN RESULTS " << (options.color ? RESET : "") << "\n\n";

    if (findings.empty()) {
        std::cout << (options.color ? GREEN : "") << "  No indicators found in scanned PHP files.\n"
                  << (options.color ? RESET : "")
                  << "  Uwaga: brak trafien nie gwarantuje, ze kod jest bezpieczny.\n\n";
    } else {
        for (const auto& f : findings) {
            std::cout << "[" << severityColor(f.severity, options.color) << severityName(f.severity)
                      << (options.color ? RESET : "") << "] ";
            std::cout << (options.color ? BLUE : "") << f.file.string()
                      << (options.color ? RESET : "") << ':' << f.line << '\n';
            std::cout << "  " << f.indicators << '\n';
            std::cout << "  " << (options.color ? MUTED : "") << f.code
                      << (options.color ? RESET : "") << "\n\n";
        }
    }

    std::cout << (options.color ? BOLD : "") << " SUMMARY " << (options.color ? RESET : "") << "\n";
    std::cout << "  PHP files read : " << stats.files << '\n'
              << "  Lines checked  : " << stats.lines << '\n'
              << "  Findings       : " << findings.size() << '\n'
              << "  " << (options.color ? RED : "") << "CRITICAL       : " << critical << (options.color ? RESET : "") << '\n'
              << "  " << (options.color ? YELLOW : "") << "HIGH           : " << high << (options.color ? RESET : "") << '\n'
              << "  " << (options.color ? PURPLE : "") << "MEDIUM         : " << medium << (options.color ? RESET : "") << '\n'
              << "  Unread/skipped : " << stats.skipped << '\n';

    if (!options.csvPath.empty()) {
        if (writeCsv(options.csvPath, findings)) {
            std::cout << "\n" << (options.color ? GREEN : "")
                      << "CSV saved: " << options.csvPath
                      << (options.color ? RESET : "") << '\n';
        } else {
            std::cerr << "\nNie udalo sie zapisac CSV: " << options.csvPath << '\n';
            return 1;
        }
    }

    std::cout << '\n' << (options.color ? MUTED : "")
              << "Static analysis only. Findings require manual review; false positives are possible.\n"
              << (options.color ? RESET : "");
    return 0;
}
