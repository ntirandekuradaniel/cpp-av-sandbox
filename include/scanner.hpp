#ifndef SCANNER_HPP
#define SCANNER_HPP

#include <filesystem>
#include <fstream>
#include <iostream>
#include <memory>
#include <sstream>
#include <string>
#include <vector>

namespace fs = std::filesystem;

// Template function: checks if `target` matches any rule in `rules`.
template <typename T>
bool matchesAnyRule(const T& target, const std::vector<T>& rules) {
    for (const auto& rule : rules) {
        if (target == rule) {
            return true;
        }
    }
    return false;
}

// Template class: stores a generic scan finding.
template <typename IndicatorType>
class ScanFinding {
private:
    std::string filePath_;
    IndicatorType indicator_;
    std::string detectorName_;

public:
    ScanFinding(std::string filePath, IndicatorType indicator, std::string detectorName)
        : filePath_(std::move(filePath)),
          indicator_(std::move(indicator)),
          detectorName_(std::move(detectorName)) {}

    const std::string& filePath() const { return filePath_; }
    const IndicatorType& indicator() const { return indicator_; }
    const std::string& detectorName() const { return detectorName_; }
};

// Base class (OOP Abstraction & Polymorphism)
class ScanStrategy {
public:
    virtual ~ScanStrategy() = default;
    virtual std::string name() const = 0;
    virtual bool isFlagged(const fs::path& filePath, const std::string& content) const = 0;
};

// Derived class 1: detects known harmless test signature strings.
class SignatureScanner : public ScanStrategy {
private:
    std::vector<std::string> signatures_;

public:
    explicit SignatureScanner(std::vector<std::string> signatures)
        : signatures_(std::move(signatures)) {}

    std::string name() const override {
        return "SignatureScanner";
    }

    bool isFlagged(const fs::path& /*filePath*/, const std::string& content) const override {
        for (const auto& sig : signatures_) {
            if (content.find(sig) != std::string::npos) {
                return true;
            }
        }
        return false;
    }
};

// Derived class 2: detects suspicious test extensions using the template helper.
class ExtensionScanner : public ScanStrategy {
private:
    std::vector<std::string> suspiciousExtensions_;

public:
    explicit ExtensionScanner(std::vector<std::string> extensions)
        : suspiciousExtensions_(std::move(extensions)) {}

    std::string name() const override {
        return "ExtensionScanner";
    }

    bool isFlagged(const fs::path& filePath, const std::string& /*content*/) const override {
        return matchesAnyRule(filePath.extension().string(), suspiciousExtensions_);
    }
};

// Harmless simulated "virus": writes a safe test marker only inside `sandbox/`.
class SandboxMarkerSimulator {
private:
    fs::path sandboxDir_;
    std::string marker_;

public:
    SandboxMarkerSimulator(fs::path sandboxDir, std::string marker)
        : sandboxDir_(std::move(sandboxDir)), marker_(std::move(marker)) {}

    void createSampleFiles() const {
        fs::create_directories(sandboxDir_);

        std::ofstream cleanFile(sandboxDir_ / "notes.txt");
        cleanFile << "Normal C++ study notes.\n";

        std::ofstream simulatedFile(sandboxDir_ / "sample_test.sim");
        simulatedFile << "Educational test file.\n";
        simulatedFile << marker_ << "\n";
    }
};

// Antivirus coordinator class
class AntivirusEngine {
private:
    std::vector<std::unique_ptr<ScanStrategy>> strategies_;

    static std::string readFileContent(const fs::path& filePath) {
        std::ifstream in(filePath, std::ios::binary);
        if (!in) {
            return "";
        }
        std::ostringstream buffer;
        buffer << in.rdbuf();
        return buffer.str();
    }

public:
    void addStrategy(std::unique_ptr<ScanStrategy> strategy) {
        strategies_.push_back(std::move(strategy));
    }

    std::vector<ScanFinding<std::string>> scanDirectory(const fs::path& targetDir) const {
        std::vector<ScanFinding<std::string>> findings;
        if (!fs::exists(targetDir) || !fs::is_directory(targetDir)) {
            return findings;
        }

        for (const auto& entry : fs::recursive_directory_iterator(targetDir)) {
            if (!entry.is_regular_file()) {
                continue;
            }

            std::string content = readFileContent(entry.path());
            for (const auto& strategy : strategies_) {
                if (strategy->isFlagged(entry.path(), content)) {
                    findings.emplace_back(
                        entry.path().string(),
                        strategy->name(),
                        strategy->name()
                    );
                    break;
                }
            }
        }
        return findings;
    }

    bool quarantineFile(const fs::path& filePath, const fs::path& quarantineDir) const {
        if (!fs::exists(filePath)) {
            return false;
        }
        fs::create_directories(quarantineDir);
        fs::path destination = quarantineDir / filePath.filename();
        fs::rename(filePath, destination);
        return true;
    }
};

#endif