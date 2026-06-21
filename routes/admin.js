/**
 * routes/admin.js
 * Router quản trị hệ thống License Key.
 * Tất cả endpoints (trừ login, seed) đều yêu cầu admin JWT.
 */

const express = require('express');
const router = express.Router();
const bcrypt = require('bcryptjs');

const { getDatabase } = require('../database/db');
const { generateKey, hashKey, extractPrefix, validateKeyFormat } = require('../utils/keyGenerator');
const { generateTokens, authenticateToken, requireAdmin } = require('../middleware/auth');
const { adminLimiter } = require('../middleware/rateLimit');

/**
 * POST /api/admin/login
 * Đăng nhập cho admin.
 * Body: { username, password }
 */
router.post('/login', adminLimiter, (req, res) => {
    try {
        const { username, password } = req.body;

        if (!username || !password) {
            return res.status(400).json({
                success: false,
                message: 'Username and password are required'
            });
        }

        const db = getDatabase();

        // Tìm user trong database
        const user = db.prepare(
            'SELECT * FROM users WHERE username = ? AND is_admin = 1'
        ).get(username);

        if (!user) {
            return res.status(401).json({
                success: false,
                message: 'Invalid credentials'
            });
        }

        // So sánh password
        const isValidPassword = bcrypt.compareSync(password, user.password_hash);
        if (!isValidPassword) {
            return res.status(401).json({
                success: false,
                message: 'Invalid credentials'
            });
        }

        // Tạo JWT tokens
        const payload = {
            userId: user.id,
            username: user.username,
            is_admin: true
        };

        const tokens = generateTokens(payload);

        res.json({
            success: true,
            token: tokens.accessToken,
            refreshToken: tokens.refreshToken,
            username: user.username
        });

    } catch (error) {
        console.error('Admin login error:', error);
        res.status(500).json({
            success: false,
            message: 'Internal server error'
        });
    }
});

/**
 * POST /api/admin/seed
 * Tạo tài khoản admin mặc định nếu chưa có admin nào.
 * Chỉ chạy được một lần.
 */
router.post('/seed', (req, res) => {
    try {
        const db = getDatabase();

        // Kiểm tra đã có admin chưa
        const adminCount = db.prepare(
            'SELECT COUNT(*) as count FROM users WHERE is_admin = 1'
        ).get();

        if (adminCount.count > 0) {
            return res.status(400).json({
                success: false,
                message: 'Admin account already exists'
            });
        }

        // Tạo admin mặc định
        const hashedPassword = bcrypt.hashSync('admin123', 10);
        db.prepare(
            'INSERT INTO users (username, password_hash, is_admin) VALUES (?, ?, 1)'
        ).run('admin', hashedPassword);

        res.json({
            success: true,
            message: 'Default admin account created (username: admin, password: admin123)'
        });

    } catch (error) {
        console.error('Seed error:', error);
        res.status(500).json({
            success: false,
            message: 'Internal server error'
        });
    }
});

// ===== CÁC ROUTES YÊU CẦU ADMIN JWT =====
// Tất cả routes bên dưới đều cần xác thực admin

router.use(authenticateToken, requireAdmin);

/**
 * POST /api/admin/keys
 * Tạo license key mới.
 * Body: { durationType, durationDays, maxDevices }
 */
router.post('/keys', (req, res) => {
    try {
        const { durationType, durationDays, maxDevices } = req.body;

        // Validate duration type
        const validTypes = ['permanent', 'day', 'week', 'month', 'year'];
        if (!validTypes.includes(durationType)) {
            return res.status(400).json({
                success: false,
                message: 'Invalid duration type. Must be: permanent, day, week, month, year'
            });
        }

        // Tạo key mới
        const plainKey = generateKey();
        const hashedKey = hashKey(plainKey);
        const keyPrefix = extractPrefix(plainKey);

        // Tính expires_at dựa trên duration type
        let expiresAt = null;
        const now = new Date();

        switch (durationType) {
            case 'permanent':
                expiresAt = null;
                break;
            case 'day':
                expiresAt = new Date(now.getTime() + (durationDays || 1) * 24 * 60 * 60 * 1000).toISOString();
                break;
            case 'week':
                expiresAt = new Date(now.getTime() + (durationDays || 7) * 24 * 60 * 60 * 1000).toISOString();
                break;
            case 'month':
                expiresAt = new Date(now.getTime() + (durationDays || 30) * 24 * 60 * 60 * 1000).toISOString();
                break;
            case 'year':
                expiresAt = new Date(now.getTime() + (durationDays || 365) * 24 * 60 * 60 * 1000).toISOString();
                break;
        }

        const db = getDatabase();

        // Lưu vào database
        const result = db.prepare(
            `INSERT INTO license_keys (key_hash, key_prefix, duration_type, duration_days, expires_at, max_devices)
             VALUES (?, ?, ?, ?, ?, ?)`
        ).run(hashedKey, keyPrefix, durationType, durationDays || 0, expiresAt, maxDevices || 3);

        res.status(201).json({
            success: true,
            message: 'License key created successfully',
            data: {
                id: result.lastInsertRowid,
                key: plainKey, // CHỈ hiển thị một lần
                keyPrefix: keyPrefix,
                durationType: durationType,
                expiresAt: expiresAt,
                maxDevices: maxDevices || 3
            }
        });

    } catch (error) {
        console.error('Create key error:', error);
        res.status(500).json({
            success: false,
            message: 'Internal server error'
        });
    }
});

/**
 * GET /api/admin/keys
 * Lấy danh sách tất cả license keys kèm thông tin thiết bị.
 */
router.get('/keys', (req, res) => {
    try {
        const db = getDatabase();

        const keys = db.prepare(`
            SELECT
                lk.*,
                (SELECT COUNT(*) FROM devices WHERE license_key_id = lk.id) as device_count,
                (SELECT MAX(last_login) FROM devices WHERE license_key_id = lk.id) as last_login
            FROM license_keys lk
            ORDER BY lk.created_at DESC
        `).all();

        res.json({
            success: true,
            data: keys
        });

    } catch (error) {
        console.error('List keys error:', error);
        res.status(500).json({
            success: false,
            message: 'Internal server error'
        });
    }
});

/**
 * GET /api/admin/keys/:id
 * Lấy chi tiết một license key: thông tin key, thiết bị, logs.
 */
router.get('/keys/:id', (req, res) => {
    try {
        const db = getDatabase();
        const keyId = req.params.id;

        const key = db.prepare('SELECT * FROM license_keys WHERE id = ?').get(keyId);
        if (!key) {
            return res.status(404).json({
                success: false,
                message: 'License key not found'
            });
        }

        const devices = db.prepare(
            'SELECT * FROM devices WHERE license_key_id = ? ORDER BY last_login DESC'
        ).all(keyId);

        const logs = db.prepare(
            'SELECT * FROM login_logs WHERE license_key_id = ? ORDER BY created_at DESC LIMIT 50'
        ).all(keyId);

        res.json({
            success: true,
            data: {
                ...key,
                devices,
                logs
            }
        });

    } catch (error) {
        console.error('Get key error:', error);
        res.status(500).json({
            success: false,
            message: 'Internal server error'
        });
    }
});

/**
 * DELETE /api/admin/keys/:id
 * Xóa một license key.
 */
router.delete('/keys/:id', (req, res) => {
    try {
        const db = getDatabase();
        const keyId = req.params.id;

        const key = db.prepare('SELECT * FROM license_keys WHERE id = ?').get(keyId);
        if (!key) {
            return res.status(404).json({
                success: false,
                message: 'License key not found'
            });
        }

        // Xóa cascade: devices, sessions, login_logs sẽ tự động xóa nhờ FK
        db.prepare('DELETE FROM license_keys WHERE id = ?').run(keyId);

        res.json({
            success: true,
            message: 'License key deleted successfully'
        });

    } catch (error) {
        console.error('Delete key error:', error);
        res.status(500).json({
            success: false,
            message: 'Internal server error'
        });
    }
});

/**
 * PATCH /api/admin/keys/:id/lock
 * Bật/tắt khóa license key.
 */
router.patch('/keys/:id/lock', (req, res) => {
    try {
        const db = getDatabase();
        const keyId = req.params.id;

        const key = db.prepare('SELECT * FROM license_keys WHERE id = ?').get(keyId);
        if (!key) {
            return res.status(404).json({
                success: false,
                message: 'License key not found'
            });
        }

        // Toggle lock status
        const newLockStatus = key.is_locked ? 0 : 1;
        db.prepare(
            "UPDATE license_keys SET is_locked = ?, updated_at = datetime('now') WHERE id = ?"
        ).run(newLockStatus, keyId);

        res.json({
            success: true,
            message: newLockStatus ? 'Key locked successfully' : 'Key unlocked successfully',
            data: { is_locked: newLockStatus }
        });

    } catch (error) {
        console.error('Toggle lock error:', error);
        res.status(500).json({
            success: false,
            message: 'Internal server error'
        });
    }
});

/**
 * PATCH /api/admin/keys/:id/extend
 * Gia hạn thời gian sử dụng của license key.
 * Body: { days }
 */
router.patch('/keys/:id/extend', (req, res) => {
    try {
        const db = getDatabase();
        const keyId = req.params.id;
        const { days } = req.body;

        if (!days || days < 1) {
            return res.status(400).json({
                success: false,
                message: 'Days must be a positive number'
            });
        }

        const key = db.prepare('SELECT * FROM license_keys WHERE id = ?').get(keyId);
        if (!key) {
            return res.status(404).json({
                success: false,
                message: 'License key not found'
            });
        }

        // Tính ngày hết hạn mới
        const currentExpiresAt = key.expires_at ? new Date(key.expires_at) : new Date();
        const newExpiresAt = new Date(currentExpiresAt.getTime() + days * 24 * 60 * 60 * 1000).toISOString();

        db.prepare(
            "UPDATE license_keys SET expires_at = ?, duration_days = duration_days + ?, updated_at = datetime('now') WHERE id = ?"
        ).run(newExpiresAt, days, keyId);

        res.json({
            success: true,
            message: `Key extended by ${days} days`,
            data: { expires_at: newExpiresAt }
        });

    } catch (error) {
        console.error('Extend key error:', error);
        res.status(500).json({
            success: false,
            message: 'Internal server error'
        });
    }
});

/**
 * GET /api/admin/keys/search?q=
 * Tìm kiếm license key theo prefix.
 */
router.get('/keys/search', (req, res) => {
    try {
        const db = getDatabase();
        const query = req.query.q || '';

        if (!query) {
            return res.status(400).json({
                success: false,
                message: 'Search query is required'
            });
        }

        const keys = db.prepare(`
            SELECT
                lk.*,
                (SELECT COUNT(*) FROM devices WHERE license_key_id = lk.id) as device_count,
                (SELECT MAX(last_login) FROM devices WHERE license_key_id = lk.id) as last_login
            FROM license_keys lk
            WHERE lk.key_prefix LIKE ?
            ORDER BY lk.created_at DESC
        `).all(`%${query}%`);

        res.json({
            success: true,
            data: keys
        });

    } catch (error) {
        console.error('Search keys error:', error);
        res.status(500).json({
            success: false,
            message: 'Internal server error'
        });
    }
});

/**
 * GET /api/admin/devices
 * Lấy danh sách tất cả thiết bị đã đăng ký.
 */
router.get('/devices', (req, res) => {
    try {
        const db = getDatabase();

        const devices = db.prepare(`
            SELECT
                d.*,
                lk.key_prefix,
                lk.duration_type
            FROM devices d
            JOIN license_keys lk ON d.license_key_id = lk.id
            ORDER BY d.last_login DESC
        `).all();

        res.json({
            success: true,
            data: devices
        });

    } catch (error) {
        console.error('List devices error:', error);
        res.status(500).json({
            success: false,
            message: 'Internal server error'
        });
    }
});

/**
 * GET /api/admin/logs
 * Lấy lịch sử đăng nhập với phân trang.
 * Query: page, limit
 */
router.get('/logs', (req, res) => {
    try {
        const db = getDatabase();
        const page = parseInt(req.query.page) || 1;
        const limit = parseInt(req.query.limit) || 20;
        const offset = (page - 1) * limit;

        const total = db.prepare('SELECT COUNT(*) as count FROM login_logs').get();
        const logs = db.prepare(`
            SELECT
                l.*,
                lk.key_prefix
            FROM login_logs l
            LEFT JOIN license_keys lk ON l.license_key_id = lk.id
            ORDER BY l.created_at DESC
            LIMIT ? OFFSET ?
        `).all(limit, offset);

        res.json({
            success: true,
            data: logs,
            pagination: {
                page: page,
                limit: limit,
                total: total.count,
                totalPages: Math.ceil(total.count / limit)
            }
        });

    } catch (error) {
        console.error('List logs error:', error);
        res.status(500).json({
            success: false,
            message: 'Internal server error'
        });
    }
});

/**
 * GET /api/admin/stats
 * Thống kê dashboard: tổng số keys, active, locked, expired, devices, logins hôm nay.
 */
router.get('/stats', (req, res) => {
    try {
        const db = getDatabase();

        const totalKeys = db.prepare('SELECT COUNT(*) as count FROM license_keys').get();
        const activeKeys = db.prepare('SELECT COUNT(*) as count FROM license_keys WHERE is_active = 1 AND is_locked = 0 AND (expires_at IS NULL OR expires_at > datetime(\'now\'))').get();
        const lockedKeys = db.prepare('SELECT COUNT(*) as count FROM license_keys WHERE is_locked = 1').get();
        const expiredKeys = db.prepare('SELECT COUNT(*) as count FROM license_keys WHERE expires_at IS NOT NULL AND expires_at < datetime(\'now\')').get();
        const totalDevices = db.prepare('SELECT COUNT(*) as count FROM devices').get();
        const loginsToday = db.prepare("SELECT COUNT(*) as count FROM login_logs WHERE date(created_at) = date('now') AND status = 'success'").get();

        res.json({
            success: true,
            data: {
                totalKeys: totalKeys.count,
                activeKeys: activeKeys.count,
                lockedKeys: lockedKeys.count,
                expiredKeys: expiredKeys.count,
                totalDevices: totalDevices.count,
                loginsToday: loginsToday.count
            }
        });

    } catch (error) {
        console.error('Stats error:', error);
        res.status(500).json({
            success: false,
            message: 'Internal server error'
        });
    }
});

module.exports = router;
