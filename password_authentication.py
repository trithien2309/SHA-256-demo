"""
Ví dụ thực tế về việc sử dụng SHA-256 trong xác thực mật khẩu
"""

import hashlib
import os
import binascii
import time

class PasswordManager:
    def __init__(self):
        # Giả lập cơ sở dữ liệu người dùng: {username: {'salt': salt, 'hashed_password': hash}}
        self.user_database = {}
    
    def register_user(self, username, password):
        """
        Đăng ký người dùng mới với username và password
        
        Args:
            username: Tên đăng nhập
            password: Mật khẩu
            
        Returns:
            bool: True nếu đăng ký thành công, False nếu username đã tồn tại
        """
        if username in self.user_database:
            print(f"Lỗi: Tên người dùng '{username}' đã tồn tại!")
            return False
        
        # Tạo salt ngẫu nhiên (giá trị thêm vào trước khi băm)
        salt = os.urandom(32)  # 32 bytes = 256 bit
        
        # Băm mật khẩu với salt
        hashed_password = self._hash_password(password, salt)
        
        # Lưu vào "cơ sở dữ liệu"
        self.user_database[username] = {
            'salt': salt,
            'hashed_password': hashed_password
        }
        
        print(f"Đăng ký thành công cho người dùng: {username}")
        return True
    
    def authenticate_user(self, username, password):
        """
        Xác thực người dùng với username và password
        
        Args:
            username: Tên đăng nhập
            password: Mật khẩu cần kiểm tra
            
        Returns:
            bool: True nếu xác thực thành công, False nếu thất bại
        """
        if username not in self.user_database:
            print(f"Lỗi: Không tìm thấy người dùng '{username}'")
            return False
        
        # Lấy salt đã lưu trữ
        salt = self.user_database[username]['salt']
        
        # Băm mật khẩu người dùng nhập vào với salt đã lưu
        hashed_password = self._hash_password(password, salt)
        
        # So sánh với giá trị đã lưu trong cơ sở dữ liệu
        if hashed_password == self.user_database[username]['hashed_password']:
            print(f"Xác thực thành công cho người dùng: {username}")
            return True
        else:
            print(f"Lỗi: Mật khẩu không chính xác cho người dùng: {username}")
            return False
    
    def _hash_password(self, password, salt):
        """
        Băm mật khẩu với salt sử dụng SHA-256
        
        Args:
            password: Mật khẩu cần băm
            salt: Giá trị salt
            
        Returns:
            bytes: Giá trị băm của (password + salt)
        """
        # Chuyển đổi mật khẩu thành bytes nếu nó là chuỗi
        if isinstance(password, str):
            password = password.encode('utf-8')
        
        # Kết hợp mật khẩu với salt
        salted_password = password + salt
        
        # Tính toán hash SHA-256
        hash_obj = hashlib.sha256(salted_password)
        
        # Trả về giá trị băm dưới dạng bytes
        return hash_obj.digest()
    
    def show_database(self):
        """
        Hiển thị cơ sở dữ liệu người dùng (chỉ để minh họa)
        """
        print("\n--- Cơ sở dữ liệu người dùng ---")
        for username, data in self.user_database.items():
            print(f"Username: {username}")
            print(f"Salt (hex): {binascii.hexlify(data['salt']).decode()}")
            print(f"Hashed Password (hex): {binascii.hexlify(data['hashed_password']).decode()}")
            print("---")

def demonstrate_timing_attack_prevention():
    """
    Minh họa cách phòng chống tấn công timing
    
    Tấn công timing: Kẻ tấn công có thể đo thời gian xử lý để xác định mật khẩu
    có đúng hay không dựa vào thời gian so sánh (nếu dừng sớm khi không khớp)
    """
    print("\n--- Phòng chống tấn công timing ---")
    
    # Mật khẩu đúng
    correct_password = b"mat_khau_dung"
    # Mật khẩu sai
    wrong_password = b"mat_khau_sai"
    
    # Tạo salt và tính hash cho mật khẩu đúng
    salt = os.urandom(32)
    correct_hash = hashlib.sha256(correct_password + salt).digest()
    
    # Hàm so sánh không an toàn (vulnerable to timing attacks)
    def insecure_compare(hash1, hash2):
        if len(hash1) != len(hash2):
            return False
        for i in range(len(hash1)):
            if hash1[i] != hash2[i]:
                return False  # Dừng ngay khi phát hiện byte không khớp
            # time.sleep(0.001)  # Giả lập thời gian xử lý
        return True
    
    # Hàm so sánh an toàn (constant-time comparison)
    def secure_compare(hash1, hash2):
        if len(hash1) != len(hash2):
            return False
        result = 0
        for i in range(len(hash1)):
            result |= hash1[i] ^ hash2[i]  # Bitwise XOR và OR
            # time.sleep(0.001)  # Giả lập thời gian xử lý
        return result == 0  # Chỉ trả về kết quả sau khi đã so sánh tất cả các bytes
    
    # Tính hash cho mật khẩu sai
    wrong_hash = hashlib.sha256(wrong_password + salt).digest()
    
    # So sánh thời gian xử lý
    print("So sánh không an toàn:")
    start = time.time()
    result1 = insecure_compare(correct_hash, correct_hash)
    end = time.time()
    print(f"  Mật khẩu đúng: {result1}, Thời gian: {(end - start) * 1000:.6f} ms")
    
    start = time.time()
    result2 = insecure_compare(correct_hash, wrong_hash)
    end = time.time()
    print(f"  Mật khẩu sai: {result2}, Thời gian: {(end - start) * 1000:.6f} ms")
    
    print("\nSo sánh an toàn (constant-time):")
    start = time.time()
    result3 = secure_compare(correct_hash, correct_hash)
    end = time.time()
    print(f"  Mật khẩu đúng: {result3}, Thời gian: {(end - start) * 1000:.6f} ms")
    
    start = time.time()
    result4 = secure_compare(correct_hash, wrong_hash)
    end = time.time()
    print(f"  Mật khẩu sai: {result4}, Thời gian: {(end - start) * 1000:.6f} ms")
    
    print("\nƯu điểm của so sánh constant-time:")
    print("- Thời gian xử lý không bị lộ thông tin về số lượng byte khớp/không khớp")
    print("- Ngăn chặn tấn công timing để đoán mật khẩu byte-by-byte")

def main():
    # Tạo đối tượng quản lý mật khẩu
    password_manager = PasswordManager()
    
    # Đăng ký người dùng
    password_manager.register_user("nguyen_van_a", "mat_khau_123")
    password_manager.register_user("tran_thi_b", "password!@#")
    
    # Hiển thị cơ sở dữ liệu
    password_manager.show_database()
    
    print("\n--- Thử nghiệm xác thực ---")
    # Xác thực thành công
    password_manager.authenticate_user("nguyen_van_a", "mat_khau_123")
    
    # Xác thực thất bại - mật khẩu sai
    password_manager.authenticate_user("nguyen_van_a", "mat_khau_456")
    
    # Xác thực thất bại - người dùng không tồn tại
    password_manager.authenticate_user("le_thi_c", "mat_khau_789")
    
    # Thử nghiệm một người dùng khác
    password_manager.authenticate_user("tran_thi_b", "password!@#")
    
    # Minh họa phòng chống tấn công timing
    demonstrate_timing_attack_prevention()
    
    print("\n--- Tổng kết ---")
    print("Ưu điểm của việc sử dụng SHA-256 kết hợp với salt:")
    print("1. Bảo vệ khỏi tấn công bằng bảng rainbow (rainbow table attack)")
    print("2. Hai người dùng có cùng mật khẩu sẽ tạo ra hash khác nhau")
    print("3. Làm cho tấn công brute-force trở nên khó khăn hơn")
    print("4. Bảo vệ mật khẩu người dùng ngay cả khi cơ sở dữ liệu bị lộ")

if __name__ == "__main__":
    main()
