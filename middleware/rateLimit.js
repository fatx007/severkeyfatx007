/**
 * middleware/rateLimit.js
 * Giới hạn tốc độ request sử dụng express-rate-limit.
 * Bảo vệ API khỏi brute force và spam.
 */

const rateLimit = require('express-rate-limit');

/**
 * Rate limiter chung cho toàn bộ API.
 * 100 requests mỗi phút cho mỗi IP.
 */
const generalLimiter = rateLimit({
    windowMs: 60 * 1000, // 1 phút
    max: 100,
    standardHeaders: true,
    legacyHeaders: false,
    message: {
        success: false,
        message: 'Too many requests, please try again later'
    }
});

/**
 * Rate limiter cho endpoint đăng nhập.
 * 5 requests mỗi phút cho mỗi IP để chống brute force.
 */
const authLimiter = rateLimit({
    windowMs: 60 * 1000, // 1 phút
    max: 5,
    standardHeaders: true,
    legacyHeaders: false,
    message: {
        success: false,
        message: 'Too many login attempts, please try again later'
    },
    // Key mặc định là IP, có thể ghi đè
    keyGenerator: (req) => {
        return req.ip || req.connection.remoteAddress;
    }
});

/**
 * Rate limiter cho admin endpoints.
 * 30 requests mỗi phút cho mỗi IP.
 */
const adminLimiter = rateLimit({
    windowMs: 60 * 1000, // 1 phút
    max: 30,
    standardHeaders: true,
    legacyHeaders: false,
    message: {
        success: false,
        message: 'Too many admin requests, please slow down'
    }
});

module.exports = {
    generalLimiter,
    authLimiter,
    adminLimiter
};
