/**
 * middleware/auth.js
 * Middleware xác thực JWT cho hệ thống License Key.
 * Hỗ trợ access token (1h) và refresh token (30d).
 */

const jwt = require('jsonwebtoken');

// Secret keys từ biến môi trường, có giá trị mặc định
const ACCESS_TOKEN_SECRET = process.env.ACCESS_TOKEN_SECRET || 'license-key-access-secret-default-2024';
const REFRESH_TOKEN_SECRET = process.env.REFRESH_TOKEN_SECRET || 'license-key-refresh-secret-default-2024';

// Thời gian hết hạn token
const ACCESS_TOKEN_EXPIRY = '1h';
const REFRESH_TOKEN_EXPIRY = '30d';

/**
 * Tạo access token và refresh token.
 * @param {object} payload - Dữ liệu cần mã hóa trong token
 * @returns {{ accessToken: string, refreshToken: string }}
 */
function generateTokens(payload) {
    const accessToken = jwt.sign(payload, ACCESS_TOKEN_SECRET, {
        expiresIn: ACCESS_TOKEN_EXPIRY
    });

    const refreshToken = jwt.sign(
        { ...payload, type: 'refresh' },
        REFRESH_TOKEN_SECRET,
        { expiresIn: REFRESH_TOKEN_EXPIRY }
    );

    return { accessToken, refreshToken };
}

/**
 * Middleware xác thực JWT access token.
 * Yêu cầu header: Authorization: Bearer <token>
 */
function authenticateToken(req, res, next) {
    const authHeader = req.headers['authorization'];
    const token = authHeader && authHeader.split(' ')[1];

    if (!token) {
        return res.status(401).json({
            success: false,
            message: 'Missing access token'
        });
    }

    jwt.verify(token, ACCESS_TOKEN_SECRET, (err, decoded) => {
        if (err) {
            if (err.name === 'TokenExpiredError') {
                return res.status(401).json({
                    success: false,
                    message: 'Token has expired',
                    code: 'TOKEN_EXPIRED'
                });
            }
            return res.status(403).json({
                success: false,
                message: 'Invalid token'
            });
        }

        req.user = decoded;
        next();
    });
}

/**
 * Middleware kiểm tra quyền admin.
 * Phải được sử dụng SAU middleware authenticateToken.
 */
function requireAdmin(req, res, next) {
    if (!req.user || !req.user.is_admin) {
        return res.status(403).json({
            success: false,
            message: 'Admin access required'
        });
    }
    next();
}

module.exports = {
    generateTokens,
    authenticateToken,
    requireAdmin,
    ACCESS_TOKEN_SECRET,
    REFRESH_TOKEN_SECRET,
    ACCESS_TOKEN_EXPIRY,
    REFRESH_TOKEN_EXPIRY
};
