import hashlib
import binascii

def sha256_hash(data):
    """
    Tạo hash SHA-256 cho dữ liệu đầu vào
    
    Args:
        data: Dữ liệu cần băm, có thể là chuỗi hoặc bytes
        
    Returns:
        Chuỗi hex biểu diễn giá trị băm SHA-256
    """
    # Chuyển đổi dữ liệu thành bytes nếu nó là chuỗi
    if isinstance(data, str):
        data = data.encode('utf-8')
        
    # Tạo đối tượng hash SHA-256
    sha256 = hashlib.sha256()
    
    # Cập nhật đối tượng hash với dữ liệu
    sha256.update(data)
    
    # Lấy giá trị băm dưới dạng hex
    hash_hex = sha256.hexdigest()
    
    return hash_hex

def sha256_file(file_path):
    """
    Tạo hash SHA-256 cho một file
    
    Args:
        file_path: Đường dẫn đến file cần băm
        
    Returns:
        Chuỗi hex biểu diễn giá trị băm SHA-256 của file
    """
    sha256 = hashlib.sha256()
    
    # Đọc file theo từng khối để xử lý file lớn hiệu quả
    with open(file_path, 'rb') as f:
        # Đọc file theo từng khối 64kb
        for chunk in iter(lambda: f.read(65536), b''):
            sha256.update(chunk)
            
    return sha256.hexdigest()

def demonstrate_avalanche_effect():
    """
    Minh họa hiệu ứng tuyết lở (avalanche effect) của SHA-256
    - Thay đổi nhỏ trong dữ liệu đầu vào sẽ dẫn đến thay đổi lớn trong đầu ra
    """
    text1 = "Đây là một văn bản mẫu."
    text2 = "Đây là một văn bản mẫu!"  # Chỉ thay đổi dấu chấm thành dấu chấm than
    
    hash1 = sha256_hash(text1)
    hash2 = sha256_hash(text2)
    
    print(f"Văn bản 1: {text1}")
    print(f"Hash SHA-256: {hash1}")
    print(f"Văn bản 2: {text2}")
    print(f"Hash SHA-256: {hash2}")
    
    # Tính số bit khác nhau giữa hai giá trị hash
    hash1_bin = bin(int(hash1, 16))[2:].zfill(256)
    hash2_bin = bin(int(hash2, 16))[2:].zfill(256)
    
    diff_bits = sum(b1 != b2 for b1, b2 in zip(hash1_bin, hash2_bin))
    print(f"Số bit khác nhau: {diff_bits} / 256 ({diff_bits/256*100:.2f}%)")

def demonstrate_hmac_sha256(key, message):
    """
    Minh họa việc sử dụng HMAC-SHA256 (Hash-based Message Authentication Code)
    
    Args:
        key: Khóa bí mật
        message: Thông điệp cần xác thực
        
    Returns:
        Chuỗi hex biểu diễn HMAC-SHA256
    """
    if isinstance(key, str):
        key = key.encode('utf-8')
    if isinstance(message, str):
        message = message.encode('utf-8')
        
    hmac_obj = hashlib.new('hmac-sha256', key)
    hmac_obj.update(message)
    return hmac_obj.hexdigest()

def main():
    # Ví dụ 1: Hash một chuỗi văn bản
    text = "Đây là một ví dụ về mã hóa SHA-256"
    hash_text = sha256_hash(text)
    print(f"Văn bản: {text}")
    print(f"SHA-256 hash: {hash_text}")
    print("-" * 50)
    
    # Ví dụ 2: Minh họa hiệu ứng tuyết lở
    demonstrate_avalanche_effect()
    print("-" * 50)
    
    # Ví dụ 3: Sử dụng HMAC-SHA256 để xác thực thông điệp
    key = "khoa_bi_mat"
    message = "Thông điệp cần xác thực"
    hmac = demonstrate_hmac_sha256(key, message)
    print(f"Khóa: {key}")
    print(f"Thông điệp: {message}")
    print(f"HMAC-SHA256: {hmac}")
    
    # Người nhận có thể xác minh tính toàn vẹn bằng cách tính toán lại HMAC
    # với cùng khóa và thông điệp, sau đó so sánh với giá trị nhận được

if __name__ == "__main__":
    main()
