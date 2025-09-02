"""
Triển khai thuật toán SHA-256 từ đầu.
Mục đích chỉ để học tập, hiểu rõ thuật toán, không nên sử dụng trong môi trường sản xuất.
"""

import struct
import binascii

# Các hằng số ban đầu (H) - 8 giá trị đầu tiên của phần thập phân của căn bậc hai của 8 số nguyên tố đầu tiên
h0 = 0x6a09e667
h1 = 0xbb67ae85
h2 = 0x3c6ef372
h3 = 0xa54ff53a
h4 = 0x510e527f
h5 = 0x9b05688c
h6 = 0x1f83d9ab
h7 = 0x5be0cd19

# Các hằng số vòng lặp (K) - 64 giá trị đầu tiên của phần thập phân của căn bậc ba của 64 số nguyên tố đầu tiên
k = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
]

def right_rotate(n, d):
    """
    Xoay vòng n sang phải d bit
    """
    return ((n >> d) | (n << (32 - d))) & 0xffffffff

def sha256(message):
    """
    Tính toán hash SHA-256 cho một thông điệp
    
    Args:
        message: Chuỗi hoặc bytes cần băm
        
    Returns:
        Chuỗi hex biểu diễn giá trị băm SHA-256
    """
    # Chuyển đổi message thành bytes nếu nó là chuỗi
    if isinstance(message, str):
        message = message.encode('utf-8')
    
    # 1. Tiền xử lý
    # 1.1 Thêm bit '1' vào cuối
    message += b'\x80'
    
    # 1.2 Thêm bit '0' cho đến khi độ dài % 64 = 56
    while len(message) % 64 != 56:
        message += b'\x00'
    
    # 1.3 Thêm độ dài ban đầu của message (tính bằng bit) dưới dạng big-endian 64-bit
    message_len_bits = (8 * (len(message) - 1 - message.count(b'\x00'))) % (2 ** 64)
    message += struct.pack('>Q', message_len_bits)
    
    # 2. Chia dữ liệu thành các khối 512 bit (64 byte)
    blocks = [message[i:i+64] for i in range(0, len(message), 64)]
    
    # 3. Khởi tạo các giá trị băm ban đầu
    h_values = [h0, h1, h2, h3, h4, h5, h6, h7]
    
    # 4. Xử lý từng khối 512 bit
    for block in blocks:
        # 4.1 Tạo lịch trình tin nhắn (message schedule): 64 từ 32 bit
        w = [0] * 64
        
        # Chia khối thành 16 từ 32 bit
        for i in range(16):
            w[i] = struct.unpack('>I', block[i*4:i*4+4])[0]
        
        # Mở rộng 16 từ thành 64 từ
        for i in range(16, 64):
            s0 = right_rotate(w[i-15], 7) ^ right_rotate(w[i-15], 18) ^ (w[i-15] >> 3)
            s1 = right_rotate(w[i-2], 17) ^ right_rotate(w[i-2], 19) ^ (w[i-2] >> 10)
            w[i] = (w[i-16] + s0 + w[i-7] + s1) & 0xffffffff
        
        # 4.2 Khởi tạo các biến làm việc
        a, b, c, d, e, f, g, h = h_values
        
        # 4.3 Thực hiện vòng lặp chính (64 vòng)
        for i in range(64):
            S1 = right_rotate(e, 6) ^ right_rotate(e, 11) ^ right_rotate(e, 25)
            ch = (e & f) ^ ((~e) & g)
            temp1 = (h + S1 + ch + k[i] + w[i]) & 0xffffffff
            S0 = right_rotate(a, 2) ^ right_rotate(a, 13) ^ right_rotate(a, 22)
            maj = (a & b) ^ (a & c) ^ (b & c)
            temp2 = (S0 + maj) & 0xffffffff
            
            h = g
            g = f
            f = e
            e = (d + temp1) & 0xffffffff
            d = c
            c = b
            b = a
            a = (temp1 + temp2) & 0xffffffff
        
        # 4.4 Cập nhật giá trị băm trung gian
        h_values[0] = (h_values[0] + a) & 0xffffffff
        h_values[1] = (h_values[1] + b) & 0xffffffff
        h_values[2] = (h_values[2] + c) & 0xffffffff
        h_values[3] = (h_values[3] + d) & 0xffffffff
        h_values[4] = (h_values[4] + e) & 0xffffffff
        h_values[5] = (h_values[5] + f) & 0xffffffff
        h_values[6] = (h_values[6] + g) & 0xffffffff
        h_values[7] = (h_values[7] + h) & 0xffffffff
    
    # 5. Tạo giá trị băm cuối cùng
    result = ""
    for h in h_values:
        result += format(h, '08x')
    
    return result

def main():
    # Ví dụ 1: Hash một chuỗi đơn giản
    message = "Đây là một ví dụ về cách triển khai SHA-256 từ đầu"
    hash_value = sha256(message)
    print(f"Thông điệp: {message}")
    print(f"SHA-256 hash: {hash_value}")
    
    # Kiểm chứng với thư viện hashlib
    import hashlib
    check = hashlib.sha256(message.encode('utf-8')).hexdigest()
    print(f"Kiểm chứng với hashlib: {check}")
    print(f"Kết quả khớp: {hash_value == check}")
    
    # Ví dụ 2: Hash chuỗi rỗng
    empty_str = ""
    hash_empty = sha256(empty_str)
    print(f"\nSHA-256 của chuỗi rỗng: {hash_empty}")
    # Giá trị chính xác của SHA-256 cho chuỗi rỗng là:
    # e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
    
    # Ví dụ 3: Hash một chuỗi có sẵn
    known_str = "abc"
    hash_known = sha256(known_str)
    print(f"\nChuỗi: {known_str}")
    print(f"SHA-256 hash: {hash_known}")
    # Giá trị chính xác của SHA-256 cho "abc" là:
    # ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad
    
    # Hiệu ứng tuyết lở (Avalanche Effect)
    str1 = "Đây là một ví dụ về SHA-256"
    str2 = "Đây là một ví dụ vế SHA-256"  # Chỉ thay đổi 'về' thành 'vế'
    
    hash1 = sha256(str1)
    hash2 = sha256(str2)
    
    print(f"\nHiệu ứng tuyết lở:")
    print(f"Chuỗi 1: {str1}")
    print(f"Hash 1: {hash1}")
    print(f"Chuỗi 2: {str2}")
    print(f"Hash 2: {hash2}")
    
    # Tính số bit khác nhau
    hash1_bin = bin(int(hash1, 16))[2:].zfill(256)
    hash2_bin = bin(int(hash2, 16))[2:].zfill(256)
    diff_bits = sum(b1 != b2 for b1, b2 in zip(hash1_bin, hash2_bin))
    print(f"Số bit khác nhau: {diff_bits}/256 ({diff_bits/256*100:.2f}%)")

if __name__ == "__main__":
    main()
