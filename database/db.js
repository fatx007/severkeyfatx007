/**
 * database/db.js
 * Kết nối và khởi tạo cơ sở dữ liệu SQLite sử dụng sql.js (pure JS, không cần native build).
 */

const initSqlJs = require('sql.js');
const path = require('path');
const fs = require('fs');

const dbPath = path.join(__dirname, 'license.db');
const schemaPath = path.join(__dirname, 'schema.sql');

let db = null;
let rawDb = null;

/**
 * Lưu database xuống file để persist dữ liệu.
 * sql.js hoạt động in-memory, cần export ra file.
 */
function saveDatabase() {
    try {
        const data = rawDb.export();
        const buffer = Buffer.from(data);
        fs.writeFileSync(dbPath, buffer);
    } catch (err) {
        console.error('Error saving database:', err.message);
    }
}

/**
 * Chuyển đổi arguments từ dạng variadic thành array params.
 * better-sqlite3 hỗ trợ cả dạng stmt.run(a, b, c) và stmt.run([a, b, c]).
 */
function normalizeParams(args) {
    if (args.length === 0) return undefined;
    if (args.length === 1) {
        const only = args[0];
        return Array.isArray(only) ? only : [only];
    }
    return Array.from(args);
}

/**
 * Tạo wrapper object có API giống better-sqlite3.
 */
function createWrapper() {
    const wrapper = {
        prepare(sqlText) {
            return {
                get(...args) {
                    const params = normalizeParams(args);
                    const stmt = rawDb.prepare(sqlText);
                    if (params !== undefined) {
                        stmt.bind(params);
                    }
                    let result = null;
                    if (stmt.step()) {
                        result = stmt.getAsObject();
                    }
                    stmt.free();
                    return result;
                },

                all(...args) {
                    const params = normalizeParams(args);
                    const stmt = rawDb.prepare(sqlText);
                    if (params !== undefined) {
                        stmt.bind(params);
                    }
                    const results = [];
                    while (stmt.step()) {
                        results.push(stmt.getAsObject());
                    }
                    stmt.free();
                    return results;
                },

                run(...args) {
                    const params = normalizeParams(args);
                    const stmt = rawDb.prepare(sqlText);
                    if (params !== undefined) {
                        stmt.bind(params);
                    }
                    stmt.step();
                    stmt.free();
                    saveDatabase();

                    // Lấy last_insert_rowid
                    let lastInsertRowid = 0;
                    try {
                        const rows = rawDb.exec("SELECT last_insert_rowid() as id");
                        if (rows.length > 0 && rows[0].values.length > 0) {
                            lastInsertRowid = rows[0].values[0][0];
                        }
                    } catch (e) {
                        // ignore
                    }

                    return {
                        lastInsertRowid,
                        changes: rawDb.getRowsModified() || 1
                    };
                }
            };
        },

        exec(sqlText) {
            rawDb.exec(sqlText);
            saveDatabase();
        }
    };

    return wrapper;
}

/**
 * Khởi tạo database.
 * Gọi một lần khi server khởi động.
 */
async function initDatabase() {
    const SQL = await initSqlJs();

    if (fs.existsSync(dbPath)) {
        const fileBuffer = fs.readFileSync(dbPath);
        rawDb = new SQL.Database(fileBuffer);
        console.log('Loaded existing database from disk');
    } else {
        rawDb = new SQL.Database();
        console.log('Created new in-memory database');
    }

    db = createWrapper();

    // Chạy schema để tạo bảng nếu chưa tồn tại
    const schema = fs.readFileSync(schemaPath, 'utf-8');
    db.exec(schema);

    console.log('Database initialized successfully');
    return db;
}

/**
 * Lấy instance database hiện tại.
 * Phải gọi initDatabase() trước khi sử dụng.
 */
function getDatabase() {
    if (!db) {
        throw new Error('Database not initialized. Call initDatabase() first.');
    }
    return db;
}

module.exports = { initDatabase, getDatabase };
