/**
 * routes/auth.js
 * Router xử lý xác thực license key và quản lý session.
 */

const express = require('express');
const router = express.Router();
const bcrypt = require('bcryptjs');
const { v4: uuidv4 } = require('uuid');

const { getDatabase } = require('../database/db');
const { hashKey, validateKeyFormat, extractPrefix } = require('../utils/keyGenerator');
const { generateTokens, authenticateToken, ACCESS_TOKEN_SECRET, REFRESH_TOKEN_SECRET } = require('../middleware/auth');
const { authLimiter } = require('../middleware/rateLimit');

/**
 * POST /api/auth/login
 * Xác thực license key và tạo session.
 * Body: { key, deviceId, deviceName, platform }
 */
router.post('/login', authLimiter, (req, res) => {
    try {
        const { key, deviceId, deviceName, platform } = req.body;

        // Validate input
        if (!key || !deviceId) {
            return res.status(400).json({
                success: false,
                message: 'Key and deviceId are required'
            });
        }

        // Validate key format
        if (!validateKeyFormat(key)) {
            return res.status(400).json({
                success: false,
                message: 'Invalid key format'
            });
        }

        const db = getDatabase();
        const hashedKey = hashKey(key);
        const ipAddress = req.ip || req.connection.remoteAddress || '';

        // Tra cứu license key trong database
        const licenseKey = db.prepare(
            'SELECT * FROM license_keys WHERE key_hash = ?'
        ).get(hashedKey);

        // Key không tồn tại
        if (!licenseKey) {
            // Ghi log thất bại
            db.prepare(
                'INSERT INTO login_logs (license_key_id, device_id, ip_address, status, reason) VALUES (NULL, ?, ?, ?, ?)'
            ).run(deviceId || '', ipAddress, 'failed', 'Key not found');

            return res.status(401).json({
                success: false,
                message: 'Invalid license key'
            });
        }

        // Kiểm tra key có active không
        if (!licenseKey.is_active) {
            db.prepare(
                'INSERT INTO login_logs (license_key_id, device_id, ip_address, status, reason) VALUES (?, ?, ?, ?, ?)'
            ).run(licenseKey.id, deviceId || '', ipAddress, 'failed', 'Key is inactive');

            return res.status(403).json({
                success: false,
                message: 'License key is not active'
            });
        }

        // Kiểm tra key có bị lock không
        if (licenseKey.is_locked) {
            db.prepare(
                'INSERT INTO login_logs (license_key_id, device_id, ip_address, status, reason) VALUES (?, ?, ?, ?, ?)'
            ).run(licenseKey.id, deviceId || '', ipAddress, 'blocked', 'Key is locked');

            return res.status(403).json({
                success: false,
                message: 'License key is locked'
            });
        }

        // Kiểm tra key đã hết hạn chưa
        if (licenseKey.expires_at && new Date(licenseKey.expires_at) < new Date()) {
            db.prepare(
                'INSERT INTO login_logs (license_key_id, device_id, ip_address, status, reason) VALUES (?, ?, ?, ?, ?)'
            ).run(licenseKey.id, deviceId || '', ipAddress, 'failed', 'Key expired');

            return res.status(403).json({
                success: false,
                message: 'License key has expired'
            });
        }

        // Kiểm tra số lượng thiết bị đã đăng ký
        const deviceCount = db.prepare(
            'SELECT COUNT(*) as count FROM devices WHERE license_key_id = ?'
        ).get(licenseKey.id);

        const existingDevice = db.prepare(
            'SELECT * FROM devices WHERE license_key_id = ? AND device_id = ?'
        ).get(licenseKey.id, deviceId);

        // Nếu thiết bị chưa tồn tại và đã đạt giới hạn thiết bị
        if (!existingDevice && deviceCount.count >= licenseKey.max_devices) {
            db.prepare(
                'INSERT INTO login_logs (license_key_id, device_id, ip_address, status, reason) VALUES (?, ?, ?, ?, ?)'
            ).run(licenseKey.id, deviceId || '', ipAddress, 'blocked', 'Device limit reached');

            return res.status(403).json({
                success: false,
                message: `Device limit reached (${licenseKey.max_devices} devices)`
            });
        }

        // Tạo hoặc cập nhật thiết bị
        let device;
        if (existingDevice) {
            db.prepare(
                'UPDATE devices SET device_name = ?, platform = ?, last_login = datetime(\'now\') WHERE id = ?'
            ).run(deviceName || '', platform || '', existingDevice.id);
            device = existingDevice;
        } else {
            const result = db.prepare(
                'INSERT INTO devices (license_key_id, device_id, device_name, platform) VALUES (?, ?, ?, ?)'
            ).run(licenseKey.id, deviceId, deviceName || '', platform || '');
            device = { id: result.lastInsertRowid };
        }

        // Tính thời gian hết hạn session (dùng expires_at của key nếu có)
        const sessionExpiry = licenseKey.expires_at
            ? new Date(licenseKey.expires_at).toISOString()
            : new Date(Date.now() + 365 * 24 * 60 * 60 * 1000).toISOString(); // 1 năm cho permanent

        // Tạo JWT tokens
        const payload = {
            licenseKeyId: licenseKey.id,
            keyPrefix: licenseKey.key_prefix,
            deviceId: device.id,
            is_admin: false
        };

        const tokens = generateTokens(payload);

        // Tạo session trong database
        db.prepare(
            'INSERT INTO sessions (license_key_id, device_id, token, refresh_token, expires_at) VALUES (?, ?, ?, ?, ?)'
        ).run(licenseKey.id, device.id, tokens.accessToken, tokens.refreshToken, sessionExpiry);

        // Ghi log đăng nhập thành công
        db.prepare(
            'INSERT INTO login_logs (license_key_id, device_id, ip_address, status, reason) VALUES (?, ?, ?, ?, ?)'
        ).run(licenseKey.id, deviceId || '', ipAddress, 'success', 'Login successful');

        // Trả về kết quả
        res.json({
            success: true,
            token: tokens.accessToken,
            refreshToken: tokens.refreshToken,
            expiresAt: sessionExpiry,
            keyPrefix: licenseKey.key_prefix,
            durationType: licenseKey.duration_type
        });

    } catch (error) {
        console.error('Login error:', error);
        res.status(500).json({
            success: false,
            message: 'Internal server error'
        });
    }
});

/**
 * POST /api/auth/refresh
 * Làm mới access token bằng refresh token.
 * Body: { refreshToken }
 */
router.post('/refresh', (req, res) => {
    try {
        const { refreshToken } = req.body;

        if (!refreshToken) {
            return res.status(400).json({
                success: false,
                message: 'Refresh token is required'
            });
        }

        const db = getDatabase();

        // Kiểm tra refresh token trong database
        const session = db.prepare(
            'SELECT * FROM sessions WHERE refresh_token = ?'
        ).get(refreshToken);

        if (!session) {
            return res.status(401).json({
                success: false,
                message: 'Invalid refresh token'
            });
        }

        // Xác thực refresh token JWT
        const jwt = require('jsonwebtoken');
        jwt.verify(refreshToken, REFRESH_TOKEN_SECRET, (err, decoded) => {
            if (err) {
                // Xóa session nếu token không hợp lệ
                db.prepare('DELETE FROM sessions WHERE refresh_token = ?').run(refreshToken);

                return res.status(401).json({
                    success: false,
                    message: 'Refresh token has expired, please login again'
                });
            }

            // Tạo tokens mới
            const payload = {
                licenseKeyId: decoded.licenseKeyId,
                keyPrefix: decoded.keyPrefix,
                deviceId: decoded.deviceId,
                is_admin: decoded.is_admin || false
            };

            const tokens = generateTokens(payload);

            // Cập nhật session trong database
            db.prepare(
                'UPDATE sessions SET token = ?, refresh_token = ?, created_at = datetime(\'now\') WHERE id = ?'
            ).run(tokens.accessToken, tokens.refreshToken, session.id);

            res.json({
                success: true,
                token: tokens.accessToken,
                refreshToken: tokens.refreshToken
            });
        });

    } catch (error) {
        console.error('Refresh error:', error);
        res.status(500).json({
            success: false,
            message: 'Internal server error'
        });
    }
});

/**
 * POST /api/auth/logout
 * Đăng xuất: xóa session khỏi database.
 * Header: Authorization: Bearer <token>
 */
router.post('/logout', authenticateToken, (req, res) => {
    try {
        const db = getDatabase();

        // Xóa session dựa trên access token
        const result = db.prepare(
            'DELETE FROM sessions WHERE token = ?'
        ).run(req.headers['authorization'].split(' ')[1]);

        res.json({
            success: true,
            message: 'Logged out successfully'
        });

    } catch (error) {
        console.error('Logout error:', error);
        res.status(500).json({
            success: false,
            message: 'Internal server error'
        });
    }
});

/**
 * GET /api/auth/verify
 * Kiểm tra xem token còn hợp lệ không.
 * Header: Authorization: Bearer <token>
 */
router.get('/verify', authenticateToken, (req, res) => {
    try {
        const db = getDatabase();

        // Kiểm tra session tồn tại trong database
        const token = req.headers['authorization'].split(' ')[1];
        const session = db.prepare(
            'SELECT s.*, lk.is_active, lk.is_locked, lk.expires_at FROM sessions s JOIN license_keys lk ON s.license_key_id = lk.id WHERE s.token = ?'
        ).get(token);

        if (!session) {
            return res.json({
                success: false,
                message: 'Session not found',
                valid: false
            });
        }

        // Kiểm tra key còn active không
        if (!session.is_active) {
            return res.json({
                success: true,
                valid: false,
                message: 'License key is no longer active'
            });
        }

        // Kiểm tra key có bị lock không
        if (session.is_locked) {
            return res.json({
                success: true,
                valid: false,
                message: 'License key is locked'
            });
        }

        // Kiểm tra session hết hạn chưa
        if (new Date(session.expires_at) < new Date()) {
            return res.json({
                success: true,
                valid: false,
                message: 'Session has expired'
            });
        }

        res.json({
            success: true,
            valid: true,
            user: {
                licenseKeyId: req.user.licenseKeyId,
                keyPrefix: req.user.keyPrefix,
                is_admin: req.user.is_admin
            }
        });

    } catch (error) {
        console.error('Verify error:', error);
        res.status(500).json({
            success: false,
            message: 'Internal server error'
        });
    }
});

module.exports = router;
