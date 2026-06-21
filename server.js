/**
 * server.js
 * Main entry point cho License Key Authentication System.
 * Khởi tạo Express server, middleware, routes và database.
 */

const express = require('express');
const cors = require('cors');
const bcrypt = require('bcryptjs');
const os = require('os');

// Import database (init sẽ gọi sau)
const { initDatabase, getDatabase } = require('./database/db');

// Import middleware
const { generalLimiter } = require('./middleware/rateLimit');

// Import routes
const authRoutes = require('./routes/auth');
const adminRoutes = require('./routes/admin');

const app = express();
const PORT = process.env.PORT || 3000;

/**
 * Cấu hình CORS - cho phép tất cả origins trong môi trường development.
 */
app.use(cors({
    origin: '*',
    methods: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'],
    allowedHeaders: ['Content-Type', 'Authorization']
}));

// Parse JSON request body
app.use(express.json({ limit: '10mb' }));
app.use(express.urlencoded({ extended: true }));

// Rate limiter chung cho tất cả requests
app.use(generalLimiter);

// Phục vụ static files cho admin dashboard
app.use('/admin', express.static('./admin'));

// Mount routes
app.use('/api/auth', authRoutes);
app.use('/api/admin', adminRoutes);

// Health check endpoint
app.get('/api/health', (req, res) => {
    res.json({
        success: true,
        message: 'License Key Authentication System is running',
        timestamp: new Date().toISOString(),
        uptime: process.uptime()
    });
});

// Root redirect
app.get('/', (req, res) => {
    res.json({
        name: 'License Key Authentication System',
        version: '1.0.0',
        endpoints: {
            auth: {
                login: 'POST /api/auth/login',
                refresh: 'POST /api/auth/refresh',
                logout: 'POST /api/auth/logout',
                verify: 'GET /api/auth/verify'
            },
            admin: {
                login: 'POST /api/admin/login',
                seed: 'POST /api/admin/seed',
                keys: {
                    list: 'GET /api/admin/keys',
                    create: 'POST /api/admin/keys',
                    detail: 'GET /api/admin/keys/:id',
                    delete: 'DELETE /api/admin/keys/:id',
                    lock: 'PATCH /api/admin/keys/:id/lock',
                    extend: 'PATCH /api/admin/keys/:id/extend',
                    search: 'GET /api/admin/keys/search?q='
                },
                devices: 'GET /api/admin/devices',
                logs: 'GET /api/admin/logs',
                stats: 'GET /api/admin/stats'
            },
            health: 'GET /api/health'
        }
    });
});

/**
 * Error handling middleware.
 */
app.use((err, req, res, next) => {
    console.error('Unhandled error:', err);

    if (err.type === 'entity.parse.failed') {
        return res.status(400).json({
            success: false,
            message: 'Invalid JSON in request body'
        });
    }

    res.status(err.status || 500).json({
        success: false,
        message: err.message || 'Internal server error'
    });
});

/**
 * Xử lý route không tồn tại (404).
 */
app.use('*', (req, res) => {
    res.status(404).json({
        success: false,
        message: `Route ${req.originalUrl} not found`
    });
});

/**
 * Seed admin account mặc định khi khởi động lần đầu.
 */
function seedDefaultAdmin() {
    try {
        const db = getDatabase();
        const admin = db.prepare(
            'SELECT * FROM users WHERE username = ?'
        ).get('admin');

        const hashedPassword = bcrypt.hashSync('admin123', 10);

        if (admin) {
            db.prepare(
                'UPDATE users SET password_hash = ?, is_admin = 1 WHERE username = ?'
            ).run(hashedPassword, 'admin');
            console.log('Admin account reset: admin / admin123');
        } else {
            db.prepare(
                'INSERT INTO users (username, password_hash, is_admin) VALUES (?, ?, 1)'
            ).run('admin', hashedPassword);
            console.log('Default admin account created: admin / admin123');
        }
    } catch (error) {
        console.error('Error seeding admin account:', error);
    }
}

/**
 * Khởi động server.
 */
async function startServer() {
    try {
        // Khởi tạo database trước
        await initDatabase();

        // Seed admin account nếu cần
        seedDefaultAdmin();

        // Lắng nghe kết nối trên tất cả network interfaces (0.0.0.0)
        app.listen(PORT, '0.0.0.0', () => {
            console.log('='.repeat(50));
            console.log('License Key Authentication System');
            console.log('='.repeat(50));
            console.log(`Server running on port ${PORT}`);
            console.log('');
            console.log('Link nội bộ cho admin:');
            // Lấy tất cả địa chỉ IP mạng nội bộ
            const interfaces = os.networkInterfaces();
            const addresses = [];
            for (const name of Object.keys(interfaces)) {
                for (const iface of interfaces[name]) {
                    if (iface.family === 'IPv4' && !iface.internal) {
                        addresses.push(iface.address);
                    }
                }
            }
            if (addresses.length > 0) {
                addresses.forEach(ip => {
                    console.log(`  http://${ip}:${PORT}/admin`);
                });
            } else {
                console.log('  http://localhost:${PORT}/admin');
            }
            console.log('');
            console.log(`Local: http://localhost:${PORT}/admin`);
            console.log(`API: http://localhost:${PORT}/api/health`);
            console.log('='.repeat(50));
        });
    } catch (error) {
        console.error('Failed to start server:', error);
        process.exit(1);
    }
}

startServer();

module.exports = app;
