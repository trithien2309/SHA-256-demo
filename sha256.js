/**
 * Triển khai SHA-256 thuần JavaScript
 * Mục đích: Học tập và hiểu rõ thuật toán
 */

// Các hằng số ban đầu (H) - 8 giá trị đầu tiên của phần thập phân của căn bậc hai của 8 số nguyên tố đầu tiên
const H = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
    0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
];

// Các hằng số vòng lặp (K) - 64 giá trị đầu tiên của phần thập phân của căn bậc ba của 64 số nguyên tố đầu tiên
const K = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
];

/**
 * Chuyển chuỗi thành mảng byte
 * @param {string} str - Chuỗi đầu vào
 * @returns {Uint8Array} - Mảng byte
 */
function stringToBytes(str) {
    const encoder = new TextEncoder();
    return encoder.encode(str);
}

/**
 * Xoay phải một số 32-bit
 * @param {number} x - Số cần xoay
 * @param {number} n - Số bit xoay
 * @returns {number} - Kết quả sau khi xoay
 */
function rightRotate(x, n) {
    return ((x >>> n) | (x << (32 - n))) >>> 0;
}

/**
 * Chuyển số thành chuỗi hex có độ dài cố định
 * @param {number} num - Số cần chuyển đổi
 * @returns {string} - Chuỗi hex
 */
function toHexString(num) {
    return num.toString(16).padStart(8, '0');
}

/**
 * Hàm SHA-256
 * @param {string|Uint8Array} message - Thông điệp cần băm
 * @returns {string} - Giá trị hash dưới dạng chuỗi hex
 */
function sha256(message) {
    // Chuyển đổi message thành bytes nếu là chuỗi
    let bytes;
    if (typeof message === 'string') {
        bytes = stringToBytes(message);
    } else if (message instanceof Uint8Array) {
        bytes = message;
    } else {
        throw new Error('Input must be string or Uint8Array');
    }

    // 1. Tiền xử lý dữ liệu
    
    // 1.1 Tính toán độ dài dữ liệu ban đầu (tính theo bit)
    const originalLength = bytes.length * 8;
    
    // 1.2 Tính số byte cần đệm
    // Cần thêm 1 bit '1' đầu tiên, sau đó là các bit '0', và cuối cùng là 64 bit biểu diễn độ dài
    // Độ dài cuối cùng phải là bội số của 512 bit (64 byte)
    const padLength = 64 - ((bytes.length + 9) % 64);
    
    // 1.3 Tạo một bộ đệm mới với kích thước thích hợp
    const paddedLength = bytes.length + 1 + padLength + 8;
    const paddedBytes = new Uint8Array(paddedLength);
    
    // 1.4 Sao chép dữ liệu ban đầu vào bộ đệm
    paddedBytes.set(bytes);
    
    // 1.5 Thêm bit '1' (0x80 = 10000000 trong binary)
    paddedBytes[bytes.length] = 0x80;
    
    // 1.6 Thêm độ dài ban đầu dưới dạng 64 bit ở cuối
    const lengthBytes = new Uint8Array(8);
    const dataView = new DataView(lengthBytes.buffer);
    dataView.setBigUint64(0, BigInt(originalLength), false); // false = big-endian
    paddedBytes.set(lengthBytes, paddedLength - 8);
    
    // 2. Khởi tạo các giá trị băm ban đầu
    const h = [...H];
    
    // 3. Xử lý từng khối 512 bit (64 byte)
    for (let i = 0; i < paddedBytes.length; i += 64) {
        // 3.1 Tạo message schedule (W)
        const w = new Uint32Array(64);
        
        // Chuyển đổi từng khối 512 bit thành 16 từ 32 bit
        for (let j = 0; j < 16; j++) {
            w[j] = (paddedBytes[i + j * 4] << 24) |
                  (paddedBytes[i + j * 4 + 1] << 16) |
                  (paddedBytes[i + j * 4 + 2] << 8) |
                  (paddedBytes[i + j * 4 + 3]);
        }
        
        // Mở rộng 16 từ thành 64 từ
        for (let j = 16; j < 64; j++) {
            const s0 = rightRotate(w[j - 15], 7) ^ rightRotate(w[j - 15], 18) ^ (w[j - 15] >>> 3);
            const s1 = rightRotate(w[j - 2], 17) ^ rightRotate(w[j - 2], 19) ^ (w[j - 2] >>> 10);
            w[j] = (w[j - 16] + s0 + w[j - 7] + s1) >>> 0;
        }
        
        // 3.2 Khởi tạo các biến làm việc
        let [a, b, c, d, e, f, g, h_val] = h;
        
        // 3.3 Thực hiện vòng lặp chính
        for (let j = 0; j < 64; j++) {
            const S1 = rightRotate(e, 6) ^ rightRotate(e, 11) ^ rightRotate(e, 25);
            const ch = (e & f) ^ ((~e) & g);
            const temp1 = (h_val + S1 + ch + K[j] + w[j]) >>> 0;
            const S0 = rightRotate(a, 2) ^ rightRotate(a, 13) ^ rightRotate(a, 22);
            const maj = (a & b) ^ (a & c) ^ (b & c);
            const temp2 = (S0 + maj) >>> 0;
            
            h_val = g;
            g = f;
            f = e;
            e = (d + temp1) >>> 0;
            d = c;
            c = b;
            b = a;
            a = (temp1 + temp2) >>> 0;
        }
        
        // 3.4 Cập nhật giá trị băm trung gian
        h[0] = (h[0] + a) >>> 0;
        h[1] = (h[1] + b) >>> 0;
        h[2] = (h[2] + c) >>> 0;
        h[3] = (h[3] + d) >>> 0;
        h[4] = (h[4] + e) >>> 0;
        h[5] = (h[5] + f) >>> 0;
        h[6] = (h[6] + g) >>> 0;
        h[7] = (h[7] + h_val) >>> 0;
    }
    
    // 4. Tạo giá trị băm cuối cùng dưới dạng chuỗi hex
    return h.map(toHexString).join('');
}

/**
 * Sử dụng Web Crypto API để xác minh kết quả (chỉ hoạt động trong trình duyệt hoặc Node.js hiện đại)
 * @param {string} message - Thông điệp cần băm
 * @returns {Promise<string>} - Giá trị hash dưới dạng chuỗi hex
 */
async function cryptoSha256(message) {
    // Chuyển đổi message thành bytes
    const encoder = new TextEncoder();
    const data = encoder.encode(message);
    
    // Sử dụng Web Crypto API
    const hashBuffer = await crypto.subtle.digest('SHA-256', data);
    
    // Chuyển đổi ArrayBuffer thành chuỗi hex
    const hashArray = Array.from(new Uint8Array(hashBuffer));
    return hashArray.map(b => b.toString(16).padStart(2, '0')).join('');
}

/**
 * Demo hiệu ứng tuyết lở (Avalanche Effect)
 */
function demonstrateAvalancheEffect() {
    const str1 = "Đây là một ví dụ về SHA-256";
    const str2 = "Đây là một ví dụ vế SHA-256"; // Chỉ thay đổi 'về' thành 'vế'
    
    const hash1 = sha256(str1);
    const hash2 = sha256(str2);
    
    console.log("Hiệu ứng tuyết lở:");
    console.log(`Chuỗi 1: ${str1}`);
    console.log(`Hash 1: ${hash1}`);
    console.log(`Chuỗi 2: ${str2}`);
    console.log(`Hash 2: ${hash2}`);
    
    // Đếm số bit khác nhau
    let diffBits = 0;
    for (let i = 0; i < hash1.length; i++) {
        const nibble1 = parseInt(hash1[i], 16);
        const nibble2 = parseInt(hash2[i], 16);
        
        // So sánh từng bit trong nibble
        let diff = nibble1 ^ nibble2; // XOR sẽ cho 1 ở các bit khác nhau
        while (diff) {
            diffBits += diff & 1; // Đếm các bit là 1
            diff >>= 1;
        }
    }
    
    console.log(`Số bit khác nhau: ${diffBits}/256 (${(diffBits/256*100).toFixed(2)}%)`);
}

/**
 * Hàm main để kiểm tra và demo
 */
async function main() {
    // Ví dụ 1: Băm chuỗi đơn giản
    const message = "Đây là một ví dụ về cách triển khai SHA-256 trong JavaScript";
    const hash = sha256(message);
    console.log(`Message: ${message}`);
    console.log(`SHA-256 hash: ${hash}`);
    
    // Kiểm chứng với Web Crypto API (nếu có sẵn)
    try {
        const cryptoHash = await cryptoSha256(message);
        console.log(`Crypto API hash: ${cryptoHash}`);
        console.log(`Kết quả khớp: ${hash === cryptoHash}`);
    } catch (error) {
        console.log("Web Crypto API không có sẵn để kiểm chứng");
    }
    
    // Ví dụ 2: Hash chuỗi rỗng
    const emptyHash = sha256("");
    console.log(`\nSHA-256 của chuỗi rỗng: ${emptyHash}`);
    console.log("Giá trị đúng của chuỗi rỗng:");
    console.log("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    
    // Ví dụ 3: Hash chuỗi "abc"
    const abcHash = sha256("abc");
    console.log(`\nSHA-256 của "abc": ${abcHash}`);
    console.log("Giá trị đúng của chuỗi \"abc\":");
    console.log("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    
    // Minh họa hiệu ứng tuyết lở
    console.log("");
    demonstrateAvalancheEffect();
}

// Thực thi main function
main().catch(console.error);

// Trong môi trường Node.js, xuất module
if (typeof module !== 'undefined' && module.exports) {
    module.exports = { sha256 };
}
