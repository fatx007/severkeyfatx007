-- Schema cho hệ thống License Key Authentication
-- Database: SQLite

-- Bảng users: lưu thông tin tài khoản admin
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    is_admin INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

-- Bảng license_keys: lưu thông tin các license key
CREATE TABLE IF NOT EXISTS license_keys (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    key_hash TEXT NOT NULL UNIQUE,
    key_prefix TEXT NOT NULL DEFAULT '',
    duration_type TEXT NOT NULL CHECK(duration_type IN ('permanent', 'day', 'week', 'month', 'year')),
    duration_days INTEGER DEFAULT 0,
    expires_at TEXT,
    is_active INTEGER NOT NULL DEFAULT 1,
    is_locked INTEGER NOT NULL DEFAULT 0,
    max_devices INTEGER NOT NULL DEFAULT 3,
    created_at TEXT NOT NULL DEFAULT (datetime('now')),
    updated_at TEXT NOT NULL DEFAULT (datetime('now'))
);

-- Bảng devices: lưu thông tin thiết bị đã đăng ký
CREATE TABLE IF NOT EXISTS devices (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    license_key_id INTEGER NOT NULL,
    device_id TEXT NOT NULL,
    device_name TEXT DEFAULT '',
    platform TEXT DEFAULT '',
    last_login TEXT NOT NULL DEFAULT (datetime('now')),
    created_at TEXT NOT NULL DEFAULT (datetime('now')),
    FOREIGN KEY (license_key_id) REFERENCES license_keys(id) ON DELETE CASCADE
);

-- Bảng sessions: quản lý phiên đăng nhập JWT
CREATE TABLE IF NOT EXISTS sessions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    license_key_id INTEGER NOT NULL,
    device_id INTEGER NOT NULL,
    token TEXT NOT NULL UNIQUE,
    refresh_token TEXT NOT NULL UNIQUE,
    expires_at TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT (datetime('now')),
    FOREIGN KEY (license_key_id) REFERENCES license_keys(id) ON DELETE CASCADE,
    FOREIGN KEY (device_id) REFERENCES devices(id) ON DELETE CASCADE
);

-- Bảng login_logs: ghi lại lịch sử đăng nhập
CREATE TABLE IF NOT EXISTS login_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    license_key_id INTEGER,
    device_id TEXT DEFAULT '',
    ip_address TEXT DEFAULT '',
    status TEXT NOT NULL CHECK(status IN ('success', 'failed', 'blocked')),
    reason TEXT DEFAULT '',
    created_at TEXT NOT NULL DEFAULT (datetime('now')),
    FOREIGN KEY (license_key_id) REFERENCES license_keys(id) ON DELETE SET NULL
);

-- Indexes để tối ưu truy vấn
CREATE INDEX IF NOT EXISTS idx_license_keys_key_hash ON license_keys(key_hash);
CREATE INDEX IF NOT EXISTS idx_license_keys_is_active ON license_keys(is_active);
CREATE INDEX IF NOT EXISTS idx_license_keys_expires_at ON license_keys(expires_at);
CREATE INDEX IF NOT EXISTS idx_devices_license_key_id ON devices(license_key_id);
CREATE INDEX IF NOT EXISTS idx_devices_device_id ON devices(device_id);
CREATE INDEX IF NOT EXISTS idx_sessions_token ON sessions(token);
CREATE INDEX IF NOT EXISTS idx_sessions_refresh_token ON sessions(refresh_token);
CREATE INDEX IF NOT EXISTS idx_login_logs_license_key_id ON login_logs(license_key_id);
CREATE INDEX IF NOT EXISTS idx_login_logs_status ON login_logs(status);
CREATE INDEX IF NOT EXISTS idx_login_logs_created_at ON login_logs(created_at);
