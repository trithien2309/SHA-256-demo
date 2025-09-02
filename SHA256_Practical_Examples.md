# Ví dụ thực tế về ứng dụng của SHA-256

## 1. Lưu trữ mật khẩu (với salt)

### Ví dụ thực tế: Hệ thống đăng nhập website

**Kịch bản**: Người dùng đăng ký tài khoản trên website

**Quy trình**:
1. Người dùng tạo tài khoản với tên người dùng "user123" và mật khẩu "Password123!"
2. Hệ thống tạo ngẫu nhiên một salt (ví dụ: "a1b2c3d4e5f6")
3. Hệ thống tính toán: SHA-256("Password123!" + "a1b2c3d4e5f6") = "8d969eef6ecad3c29a3a629280e686cf0c3f5d5a86aff3ca12020c923adc6c92"
4. Hệ thống lưu trữ trong cơ sở dữ liệu:
   ```
   username: user123
   salt: a1b2c3d4e5f6
   hashed_password: 8d969eef6ecad3c29a3a629280e686cf0c3f5d5a86aff3ca12020c923adc6c92
   ```

**Khi đăng nhập**:
1. Người dùng nhập tên người dùng "user123" và mật khẩu "Password123!"
2. Hệ thống lấy salt đã lưu trữ: "a1b2c3d4e5f6"
3. Hệ thống tính toán: SHA-256("Password123!" + "a1b2c3d4e5f6")
4. So sánh kết quả với giá trị hashed_password trong cơ sở dữ liệu
5. Nếu khớp, cho phép đăng nhập

**Lợi ích**:
- Ngay cả khi cơ sở dữ liệu bị rò rỉ, kẻ tấn công không thể biết mật khẩu gốc
- Salt khiến việc sử dụng bảng rainbow vô hiệu (không thể tạo sẵn bảng hash)
- Người dùng khác nhau có cùng mật khẩu sẽ tạo ra hash khác nhau do salt khác nhau

**Ví dụ mã nguồn Python**:
```python
import hashlib
import os

def register_user(username, password):
    # Tạo salt ngẫu nhiên
    salt = os.urandom(16).hex()
    
    # Kết hợp mật khẩu với salt và tạo hash
    salted_password = password + salt
    hash_obj = hashlib.sha256(salted_password.encode())
    password_hash = hash_obj.hexdigest()
    
    # Lưu vào "cơ sở dữ liệu"
    print(f"Đã lưu trong cơ sở dữ liệu:")
    print(f"Username: {username}")
    print(f"Salt: {salt}")
    print(f"Hashed password: {password_hash}")
    
    # Trong thực tế, bạn sẽ lưu vào DB:
    # db.execute("INSERT INTO users (username, salt, password_hash) VALUES (?, ?, ?)", 
    #            username, salt, password_hash)
    
    return salt, password_hash

def authenticate_user(username, password, stored_salt, stored_hash):
    # Tính toán hash từ mật khẩu nhập vào và salt đã lưu
    salted_password = password + stored_salt
    hash_obj = hashlib.sha256(salted_password.encode())
    password_hash = hash_obj.hexdigest()
    
    # So sánh với hash đã lưu
    if password_hash == stored_hash:
        print(f"Đăng nhập thành công cho {username}!")
        return True
    else:
        print(f"Đăng nhập thất bại cho {username}!")
        return False

# Ví dụ sử dụng
username = "user123"
password = "Password123!"

# Đăng ký
salt, hash_value = register_user(username, password)

# Đăng nhập thành công
authenticate_user(username, password, salt, hash_value)

# Đăng nhập thất bại
authenticate_user(username, "WrongPassword", salt, hash_value)
```

## 2. Chữ ký số (Digital Signatures)

### Ví dụ thực tế: Ký tài liệu PDF

**Kịch bản**: Một công ty cần ký tài liệu hợp đồng PDF để đảm bảo tính xác thực

**Quy trình**:
1. Người dùng có tài liệu PDF cần ký
2. Hệ thống tính toán SHA-256 hash của toàn bộ nội dung tài liệu PDF
3. Hash này được mã hóa bằng khóa riêng tư của người ký (thường sử dụng RSA) để tạo chữ ký
4. Chữ ký số và khóa công khai được đính kèm vào tài liệu

**Khi xác minh**:
1. Người nhận tính toán SHA-256 hash của nội dung PDF (không bao gồm phần chữ ký)
2. Giải mã chữ ký số bằng khóa công khai để lấy hash gốc
3. So sánh hai giá trị hash - nếu khớp, tài liệu không bị thay đổi và được ký bởi người sở hữu khóa riêng tư

**Ví dụ thực tế**: Chữ ký số Adobe, DocuSign, các chứng chỉ số của chính phủ

**Ví dụ mã nguồn Python** (sử dụng thư viện cryptography):
```python
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.serialization import load_pem_private_key, load_pem_public_key

def generate_keys():
    # Tạo cặp khóa RSA
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048
    )
    public_key = private_key.public_key()
    return private_key, public_key

def sign_document(document_content, private_key):
    # Tính hash SHA-256 và ký
    signature = private_key.sign(
        document_content,
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH
        ),
        hashes.SHA256()
    )
    return signature

def verify_signature(document_content, signature, public_key):
    try:
        # Xác thực chữ ký
        public_key.verify(
            signature,
            document_content,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH
            ),
            hashes.SHA256()
        )
        return True
    except Exception:
        return False

# Ví dụ sử dụng
# 1. Tạo cặp khóa
private_key, public_key = generate_keys()

# 2. Tài liệu cần ký
document = b"Day la mot hop dong quan trong can duoc ky so."

# 3. Ký tài liệu
signature = sign_document(document, private_key)

# 4. Xác minh chữ ký (tài liệu không bị thay đổi)
print("Xác minh chữ ký trên tài liệu gốc:", 
      verify_signature(document, signature, public_key))

# 5. Xác minh chữ ký trên tài liệu bị sửa đổi
modified_document = b"Day la mot hop dong quan trong DA BI THAY DOI."
print("Xác minh chữ ký trên tài liệu bị sửa đổi:", 
      verify_signature(modified_document, signature, public_key))
```

## 3. Chứng chỉ SSL/TLS

### Ví dụ thực tế: Kết nối HTTPS an toàn đến website ngân hàng

**Kịch bản**: Người dùng truy cập website ngân hàng qua HTTPS

**Quy trình**:
1. Khi truy cập https://bank.example.com, máy chủ gửi chứng chỉ SSL/TLS
2. Chứng chỉ chứa khóa công khai của máy chủ và được ký bởi một Certificate Authority (CA)
3. Trình duyệt xác minh chữ ký của CA trên chứng chỉ bằng cách:
   - Tính toán SHA-256 hash của thông tin chứng chỉ
   - Giải mã chữ ký số trên chứng chỉ bằng khóa công khai của CA
   - So sánh hai giá trị hash

4. Sau khi xác minh, trình duyệt và máy chủ thiết lập kết nối mã hóa

**Trong quá trình truyền dữ liệu**:
1. Mỗi gói tin được tính toán HMAC-SHA256 để đảm bảo tính toàn vẹn
2. Người nhận xác minh HMAC trước khi xử lý dữ liệu

**Ví dụ thực tế**: Bất kỳ website nào sử dụng HTTPS (ngân hàng, email, mạng xã hội)

**Kiểm tra chứng chỉ SSL trong trình duyệt**:
1. Nhấp vào biểu tượng khóa bên cạnh URL
2. Xem thông tin chứng chỉ, bao gồm thuật toán băm được sử dụng (thường là SHA-256)

**Ví dụ mã nguồn OpenSSL Command**:
```bash
# Hiển thị thông tin chứng chỉ SSL của một trang web
openssl s_client -connect www.google.com:443 -showcerts

# Xác minh chứng chỉ với CA root
openssl verify -CAfile root-ca.pem certificate.pem
```

## 4. Kiểm tra tính toàn vẹn của file

### Ví dụ thực tế: Tải xuống và xác minh phần mềm

**Kịch bản**: Tải xuống bản cài đặt Ubuntu Linux

**Quy trình**:
1. Người dùng tải file ISO Ubuntu từ trang web chính thức
2. Trang web hiển thị giá trị SHA-256 hash của file ISO chính thức
3. Sau khi tải xuống, người dùng tính toán SHA-256 của file tải xuống
4. So sánh hash tính được với hash chính thức - nếu khớp, file không bị hỏng/sửa đổi

**Lợi ích**:
- Phát hiện tải xuống bị hỏng
- Phát hiện file bị thay đổi do phần mềm độc hại

**Ví dụ thực tế**:
- Ubuntu, Debian và hầu hết các bản phân phối Linux cung cấp hash SHA-256
- Microsoft cung cấp hash cho Windows ISO
- Các công cụ phần mềm như PGP, Git sử dụng hash để xác minh tính toàn vẹn

**Ví dụ lệnh kiểm tra trên Windows**:
```powershell
# Tính SHA-256 hash của file
Get-FileHash -Path "ubuntu-22.04-desktop-amd64.iso" -Algorithm SHA256

# So sánh với hash chính thức (ví dụ: 84aeaf7823c8c61baa0ae862d0a06b03409394800000b3235854a6b38eb4856f)
```

**Ví dụ lệnh kiểm tra trên Linux/macOS**:
```bash
# Tính SHA-256 hash của file
sha256sum ubuntu-22.04-desktop-amd64.iso

# Hoặc sử dụng file hash đã được cung cấp
sha256sum -c SHA256SUMS
```

**Ví dụ mã nguồn Python**:
```python
import hashlib

def calculate_file_hash(filename):
    # Tạo đối tượng hash
    sha256_hash = hashlib.sha256()
    
    # Mở và đọc file theo từng khối
    with open(filename, "rb") as f:
        # Đọc và cập nhật hash theo từng khối 4K
        for byte_block in iter(lambda: f.read(4096), b""):
            sha256_hash.update(byte_block)
    
    # Trả về hash dưới dạng hex string
    return sha256_hash.hexdigest()

def verify_file_integrity(filename, expected_hash):
    calculated_hash = calculate_file_hash(filename)
    
    if calculated_hash == expected_hash:
        print(f"✅ Xác minh thành công! File {filename} không bị thay đổi.")
        print(f"Hash tính toán: {calculated_hash}")
        return True
    else:
        print(f"❌ Xác minh thất bại! File {filename} có thể đã bị thay đổi.")
        print(f"Hash kỳ vọng:  {expected_hash}")
        print(f"Hash tính toán: {calculated_hash}")
        return False

# Ví dụ sử dụng
filename = "ubuntu-22.04-desktop-amd64.iso"
expected_hash = "84aeaf7823c8c61baa0ae862d0a06b03409394800000b3235854a6b38eb4856f"

# Xác minh tính toàn vẹn của file
verify_file_integrity(filename, expected_hash)
```

## Tổng kết và các công cụ thực tế

### Lưu trữ mật khẩu
- **Công cụ**: bcrypt, Argon2, PBKDF2 (các công cụ hiện đại thường sử dụng thuật toán chậm hơn SHA-256)
- **Framework**: Django (Python), Laravel (PHP), Spring Security (Java) đều sử dụng hash + salt để lưu trữ mật khẩu

### Chữ ký số
- **Công cụ**: OpenSSL, GnuPG, Microsoft SignTool
- **Ứng dụng**: DocuSign, Adobe Sign, các hệ thống ký số của chính phủ

### Chứng chỉ SSL/TLS
- **Công cụ**: OpenSSL, Let's Encrypt, Certbot
- **Nhà cung cấp**: DigiCert, Comodo, Let's Encrypt, GlobalSign

### Kiểm tra tính toàn vẹn file
- **Công cụ**: md5sum, sha256sum, Get-FileHash (PowerShell)
- **Ứng dụng**: Hầu hết các trang phân phối phần mềm chính thức đều cung cấp hash SHA-256
