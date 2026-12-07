#pragma once

#include "intriqo/events/security_event.hpp"
#include <atomic>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <mutex>

namespace intriqo::transport {

struct EventDeliveryStatistics {
    std::uint64_t events_emitted{0};      ///< Successfully acknowledged events
    std::uint64_t event_sink_failures{0}; ///< Rejections and failed sink operations
    std::uint64_t queue_depth{0};         ///< Pending events, excluding the worker's event
    std::uint64_t queue_peak_depth{0};
    std::uint64_t queue_overflows{0};
    double event_sink_seconds{0.0};       ///< Actual underlying submit/flush time
};

class SecurityEventSink {
public:
    virtual ~SecurityEventSink() = default;
    virtual bool submit(const events::SecurityEvent& event) noexcept = 0;
    virtual bool prepare() noexcept { return true; }
    virtual bool flush() noexcept { return true; }
    [[nodiscard]] virtual std::string error() const { return {}; }
    [[nodiscard]] virtual std::optional<EventDeliveryStatistics>
    delivery_statistics() const noexcept { return std::nullopt; }
};

class FileEventSink final : public SecurityEventSink {
public:
    explicit FileEventSink(std::string path);
    bool prepare() noexcept override;
    bool submit(const events::SecurityEvent&) noexcept override;
    [[nodiscard]] std::string error() const override;
private:
    std::string path_;
    mutable std::mutex mutex_;
    std::string error_;
};

class HttpEventSink final : public SecurityEventSink {
public:
    struct Config {
        std::string url{"http://127.0.0.1:8000/api/v1/events"};
        long timeout_seconds{3};
        std::string bearer_token;
    };
    HttpEventSink();
    explicit HttpEventSink(Config config);
    bool submit(const events::SecurityEvent&) noexcept override;
    [[nodiscard]] long last_status_code() const noexcept;
    [[nodiscard]] std::string last_error() const;
    [[nodiscard]] std::string error() const override;

    /// Thread-safe token replacement between requests (Phase 8.4).
    ///
    /// Replaces the bearer token used for all subsequent HTTP requests.
    /// Safe to call concurrently with submit() — the new token takes effect
    /// at the boundary between requests (submit_mutex_ serialises both).
    ///
    /// Never logs the new token value.  Returns false if the token is empty.
    bool update_bearer_token(std::string new_token) noexcept;

    /// Read a token from a KEY=VALUE credential file and call update_bearer_token().
    ///
    /// The file must contain exactly one "INTRIQO_CONTROL_PLANE_TOKEN=<jwt>" line.
    /// Bare JWT files (no KEY= prefix) are also accepted for backward compatibility
    /// with the raw-output format of identity-admin.py --output.
    /// The file must not be a symlink.  Returns false on any read or parse error.
    bool reload_token_from_file(const std::string& credential_file_path) noexcept;

private:
    // bearer_token_ inside config_ is accessed under submit_mutex_.
    // update_bearer_token() acquires submit_mutex_ before replacing the value
    // so that no submit() call reads a partially-updated token.
    Config config_;
    std::mutex submit_mutex_;
    mutable std::mutex mutex_;
    long last_status_code_{0};
    std::string last_error_;
};

} // namespace intriqo::transport
