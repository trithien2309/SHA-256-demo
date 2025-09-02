"""
Demo các ứng dụng thực tế của SHA-256:
1. Lưu trữ mật khẩu với salt
2. Chữ ký số cho tài liệu
3. Mô phỏng xác thực SSL/TLS
4. Kiểm tra tính toàn vẹn file
"""

import hashlib
import os
import hmac
import base64
import time
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes, serialization

class SHA256Demo:
    def __init__(self):
        # Tạo thư mục lưu file tạm nếu chưa tồn tại
        os.makedirs("temp", exist_ok=True)
        
    def demo_all(self):
        print("=" * 50)
        print("DEMO ỨNG DỤNG THỰC TẾ CỦA SHA-256")
        print("=" * 50)
        
        # Demo 1: Lưu trữ mật khẩu
        self.demo_password_storage()
        
        # Demo 2: Chữ ký số
        self.demo_digital_signature()
        
        # Demo 3: SSL/TLS (mô phỏng)
        self.demo_ssl_tls()
        
        # Demo 4: Kiểm tra tính toàn vẹn file
        self.demo_file_integrity()
    
    def demo_password_storage(self):
        print("\n" + "=" * 50)
        print("DEMO 1: LƯU TRỮ MẬT KHẨU VỚI SALT")
        print("=" * 50)
        
        # Đăng ký người dùng mới
        username = "nguyen_van_a"
        password = "Mat_khau@123"
        
        # Tạo salt ngẫu nhiên
        salt = os.urandom(16)
        
        # Kết hợp mật khẩu với salt và băm
        salted_password = password.encode() + salt
        hash_obj = hashlib.sha256(salted_password)
        password_hash = hash_obj.hexdigest()
        
        print(f"Đăng ký người dùng mới: {username}")
        print(f"Mật khẩu: {password}")
        print(f"Salt (hex): {salt.hex()}")
        print(f"Hashed password: {password_hash}")
        
        # Lưu vào "cơ sở dữ liệu"
        print("\nLưu vào cơ sở dữ liệu:")
        print(f"username: {username}")
        print(f"salt: {salt.hex()}")
        print(f"password_hash: {password_hash}")
        
        # Mô phỏng đăng nhập thành công
        print("\nĐăng nhập với mật khẩu đúng:")
        login_password = "Mat_khau@123"
        salted_login = login_password.encode() + salt
        login_hash = hashlib.sha256(salted_login).hexdigest()
        
        if login_hash == password_hash:
            print("✅ Đăng nhập thành công!")
        else:
            print("❌ Đăng nhập thất bại!")
            
        # Mô phỏng đăng nhập thất bại
        print("\nĐăng nhập với mật khẩu sai:")
        wrong_password = "password123"
        salted_wrong = wrong_password.encode() + salt
        wrong_hash = hashlib.sha256(salted_wrong).hexdigest()
        
        if wrong_hash == password_hash:
            print("✅ Đăng nhập thành công!")
        else:
            print("❌ Đăng nhập thất bại!")
    
    def demo_digital_signature(self):
        print("\n" + "=" * 50)
        print("DEMO 2: CHỮ KÝ SỐ VỚI SHA-256")
        print("=" * 50)
        
        # Tạo cặp khóa RSA
        private_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=2048
        )
        public_key = private_key.public_key()
        
        print("Đã tạo cặp khóa RSA (2048 bit)")
        
        # Tạo một tài liệu mẫu
        document = b"Day la mot tai lieu quan trong can duoc ky so de xac thuc nguon goc."
        print(f"\nTài liệu gốc: {document.decode()}")
        
        # Tính hash SHA-256 của tài liệu
        document_hash = hashlib.sha256(document).digest()
        print(f"SHA-256 hash của tài liệu: {document_hash.hex()}")
        
        # Ký hash bằng khóa riêng tư
        signature = private_key.sign(
            document_hash,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH
            ),
            hashes.SHA256()
        )
        
        print(f"Chữ ký số (base64): {base64.b64encode(signature).decode()}")
        
        # Lưu tài liệu và chữ ký
        with open("temp/document.txt", "wb") as f:
            f.write(document)
        
        with open("temp/signature.bin", "wb") as f:
            f.write(signature)
        
        print(f"\nTài liệu đã được lưu tại: temp/document.txt")
        print(f"Chữ ký đã được lưu tại: temp/signature.bin")
        
        # Xác minh chữ ký với tài liệu gốc
        print("\nXác minh chữ ký với tài liệu gốc:")
        try:
            # Tính lại hash của tài liệu
            verify_hash = hashlib.sha256(document).digest()
            
            # Xác minh chữ ký
            public_key.verify(
                signature,
                verify_hash,
                padding.PSS(
                    mgf=padding.MGF1(hashes.SHA256()),
                    salt_length=padding.PSS.MAX_LENGTH
                ),
                hashes.SHA256()
            )
            print("✅ Xác minh thành công! Tài liệu hợp lệ và không bị thay đổi.")
        except Exception as e:
            print(f"❌ Xác minh thất bại! {e}")
        
        # Xác minh chữ ký với tài liệu bị sửa đổi
        print("\nXác minh chữ ký với tài liệu bị sửa đổi:")
        modified_document = b"Day la mot tai lieu quan trong DA BI THAY DOI."
        try:
            # Tính hash của tài liệu bị sửa đổi
            modified_hash = hashlib.sha256(modified_document).digest()
            
            # Xác minh chữ ký
            public_key.verify(
                signature,
                modified_hash,
                padding.PSS(
                    mgf=padding.MGF1(hashes.SHA256()),
                    salt_length=padding.PSS.MAX_LENGTH
                ),
                hashes.SHA256()
            )
            print("✅ Xác minh thành công! (Điều này không nên xảy ra)")
        except Exception as e:
            print("❌ Xác minh thất bại! Tài liệu đã bị thay đổi.")
    
    def demo_ssl_tls(self):
        print("\n" + "=" * 50)
        print("DEMO 3: MÔ PHỎNG SSL/TLS VỚI SHA-256")
        print("=" * 50)
        
        # Mô phỏng SSL handshake và truyền dữ liệu
        
        print("Mô phỏng quá trình thiết lập kết nối SSL/TLS:")
        
        # 1. Tạo khóa cho Server
        server_private_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=2048
        )
        server_public_key = server_private_key.public_key()
        
        print("1. Server tạo cặp khóa RSA")
        
        # 2. Tạo chứng chỉ (đơn giản hóa)
        cert_info = b"example.com,Organization,VN,SHA-256withRSA"
        cert_hash = hashlib.sha256(cert_info).digest()
        
        # Giả sử CA đã ký chứng chỉ này
        ca_private_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=2048
        )
        ca_signature = ca_private_key.sign(
            cert_hash,
            padding.PKCS1v15(),
            hashes.SHA256()
        )
        
        print("2. Certificate Authority (CA) ký chứng chỉ server")
        
        # 3. Client xác minh chứng chỉ
        print("3. Client xác thực chứng chỉ từ server")
        # (Đây là mô phỏng, trong thực tế trình duyệt sẽ làm điều này)
        
        # 4. Client và Server trao đổi khóa đối xứng
        print("4. Client và Server trao đổi khóa phiên (session key)")
        session_key = os.urandom(32)  # 256-bit key for AES-256
        
        # 5. Truyền dữ liệu với HMAC-SHA256
        print("\nMô phỏng truyền dữ liệu với HMAC-SHA256:")
        
        # Client gửi dữ liệu
        message = b"Chuyen tien 5.000.000 VND den tai khoan 12345678"
        
        # Tạo HMAC cho tin nhắn
        hmac_obj = hmac.new(session_key, message, hashlib.sha256)
        message_hmac = hmac_obj.digest()
        
        print(f"Tin nhắn gốc: {message.decode()}")
        print(f"HMAC-SHA256: {message_hmac.hex()}")
        
        # Mô phỏng gửi tin nhắn + HMAC
        print("\nTin nhắn đang được gửi qua kết nối an toàn...")
        time.sleep(1)
        
        # Server xác minh HMAC
        server_hmac = hmac.new(session_key, message, hashlib.sha256).digest()
        
        if hmac.compare_digest(message_hmac, server_hmac):
            print("✅ Server xác minh thành công! Tin nhắn không bị thay đổi.")
        else:
            print("❌ Server xác minh thất bại! Tin nhắn có thể đã bị can thiệp.")
        
        # Mô phỏng tin nhắn bị thay đổi
        print("\nMô phỏng tin nhắn bị thay đổi trong quá trình truyền:")
        tampered_message = b"Chuyen tien 50.000.000 VND den tai khoan 87654321"
        
        # Kẻ tấn công không có session key để tạo HMAC hợp lệ
        # Server xác minh HMAC với tin nhắn bị thay đổi
        server_hmac = hmac.new(session_key, tampered_message, hashlib.sha256).digest()
        
        if hmac.compare_digest(message_hmac, server_hmac):
            print("✅ Server xác minh thành công! (Điều này không nên xảy ra)")
        else:
            print("❌ Server phát hiện tin nhắn bị thay đổi! Giao dịch bị từ chối.")
    
    def demo_file_integrity(self):
        print("\n" + "=" * 50)
        print("DEMO 4: KIỂM TRA TÍNH TOÀN VẸN FILE")
        print("=" * 50)
        
        # Tạo file mẫu
        file_path = "temp/example_software.dat"
        with open(file_path, "wb") as f:
            # Tạo file 1MB với dữ liệu ngẫu nhiên
            f.write(os.urandom(1024 * 1024))
        
        print(f"Đã tạo file mẫu: {file_path} (1MB)")
        
        # Tính hash SHA-256 của file
        file_hash = self.calculate_file_hash(file_path)
        
        # Lưu hash vào file riêng (giống như nhà phát triển phần mềm cung cấp)
        hash_file = "temp/example_software.dat.sha256"
        with open(hash_file, "w") as f:
            f.write(file_hash)
        
        print(f"SHA-256 hash của file: {file_hash}")
        print(f"Hash đã được lưu vào: {hash_file}")
        
        # Mô phỏng người dùng tải xuống và xác minh file
        print("\nMô phỏng người dùng xác minh file tải xuống:")
        
        # Đọc hash từ file
        with open(hash_file, "r") as f:
            expected_hash = f.read().strip()
        
        # Tính hash của file đã tải
        downloaded_hash = self.calculate_file_hash(file_path)
        
        # So sánh
        if downloaded_hash == expected_hash:
            print("✅ Xác minh thành công! File không bị thay đổi.")
        else:
            print("❌ Xác minh thất bại! File có thể đã bị sửa đổi.")
        
        # Mô phỏng file bị sửa đổi
        print("\nMô phỏng file bị sửa đổi:")
        
        # Sửa đổi một byte trong file
        with open(file_path, "r+b") as f:
            f.seek(1000)  # Đến vị trí byte thứ 1000
            f.write(b"\xFF")  # Ghi đè một byte
        
        print("Đã thay đổi 1 byte trong file")
        
        # Tính hash mới
        modified_hash = self.calculate_file_hash(file_path)
        
        # So sánh lại
        if modified_hash == expected_hash:
            print("✅ Xác minh thành công! (Điều này không nên xảy ra)")
        else:
            print("❌ Xác minh thất bại! Phát hiện file đã bị sửa đổi.")
            print(f"Hash kỳ vọng:  {expected_hash}")
            print(f"Hash tính toán: {modified_hash}")
    
    def calculate_file_hash(self, filename):
        """Tính SHA-256 hash của một file"""
        sha256_hash = hashlib.sha256()
        
        with open(filename, "rb") as f:
            # Đọc và update hash theo từng khối 4K
            for byte_block in iter(lambda: f.read(4096), b""):
                sha256_hash.update(byte_block)
        
        return sha256_hash.hexdigest()

if __name__ == "__main__":
    # Chạy demo
    demo = SHA256Demo()
    demo.demo_all()
    
    print("\n" + "=" * 50)
    print("Demo hoàn tất! Các file tạm được lưu trong thư mục 'temp'")
    print("=" * 50)
