/**
 * utils/keyGenerator.js
 * Các hàm tiện ích để tạo, hash và validate license key.
 */

const crypto = require('crypto');

// Tiền tố mặc định cho license key
const KEY_PREFIX = 'Fatx007';
// Độ dài mỗi segment (số ký tự hex)
const SEGMENT_LENGTH = 4;
// Số segment sau prefix
const NUM_SEGMENTS = 3;

/**
 * Tạo một license key ngẫu nhiên theo định dạng: Fatx007-XXXX-XXXX-XXXX
 * Sử dụng crypto.randomBytes để đảm bảo tính ngẫu nhiên bảo mật.
 * @returns {string} License key hoàn chỉnh
 */
function generateKey() {
    // Tạo các byte ngẫu nhiên
    const totalBytes = SEGMENT_LENGTH * NUM_SEGMENTS;
    const bytes = crypto.randomBytes(totalBytes);

    // Chia thành các segment và chuyển thành hex in hoa
    const segments = [];
    for (let i = 0; i < NUM_SEGMENTS; i++) {
        const segmentBytes = bytes.slice(i * SEGMENT_LENGTH, (i + 1) * SEGMENT_LENGTH);
        const hex = segmentBytes.toString('hex').toUpperCase();
        segments.push(hex);
    }

    return `${KEY_PREFIX}-${segments.join('-')}`;
}

/**
 * Hash license key sử dụng SHA-256.
 * @param {string} key - License key plaintext
 * @returns {string} Chuỗi hash hex
 */
function hashKey(key) {
    return crypto.createHash('sha256').update(key).digest('hex');
}

/**
 * Kiểm tra định dạng license key.
 * Định dạng: Fatx007-XXXX-XXXX-XXXX (X = ký tự hex in hoa)
 * @param {string} key - License key cần kiểm tra
 * @returns {boolean} True nếu định dạng hợp lệ
 */
function validateKeyFormat(key) {
    const pattern = /^Fatx007-[A-F0-9]{4}-[A-F0-9]{4}-[A-F0-9]{4}$/;
    return pattern.test(key);
}

/**
 * Trích xuất phần prefix từ license key.
 * @param {string} key - License key hoàn chỉnh
 * @returns {string} Prefix (Fatx007)
 */
function extractPrefix(key) {
    return key.split('-')[0];
}

module.exports = {
    generateKey,
    hashKey,
    validateKeyFormat,
    extractPrefix,
    KEY_PREFIX
};
