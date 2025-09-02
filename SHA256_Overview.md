# Mã hóa SHA-256: Tổng quan và Nghiên cứu

## 1. Giới thiệu về SHA-256

SHA-256 (Secure Hash Algorithm 256-bit) là một hàm băm mật mã thuộc họ SHA-2, được thiết kế bởi Cơ quan An ninh Quốc gia Hoa Kỳ (NSA) và công bố năm 2001. SHA-256 tạo ra giá trị băm 256 bit (32 byte), thường được biểu diễn dưới dạng chuỗi 64 ký tự hệ thập lục phân.

SHA-256 được phát triển để khắc phục các điểm yếu được phát hiện trong các thuật toán tiền nhiệm như SHA-1 và MD5, đồng thời cung cấp độ an toàn cao hơn.

## 2. Đặc điểm kỹ thuật

### 2.1. Đầu vào và Đầu ra
- **Đầu vào**: Dữ liệu có độ dài tùy ý (lý thuyết tối đa là 2^64 - 1 bit)
- **Đầu ra**: Chuỗi hash có độ dài cố định 256 bit (32 byte)

### 2.2. Cấu trúc tổng thể
SHA-256 hoạt động theo nguyên tắc Merkle-Damgård:
1. Đệm dữ liệu đầu vào
2. Chia dữ liệu thành các khối 512 bit
3. Xử lý từng khối theo một quy trình lặp đi lặp lại
4. Tạo ra giá trị băm cuối cùng

### 2.3. Các hằng số ban đầu
SHA-256 sử dụng tám hằng số ban đầu (H₀ đến H₇), được lấy từ phần thập phân của căn bậc hai của 8 số nguyên tố đầu tiên (2, 3, 5, 7, 11, 13, 17, 19).

### 2.4. Các hàm logic cơ bản
SHA-256 sử dụng các hàm logic sau:
- Ch(x, y, z) = (x ∧ y) ⊕ (¬x ∧ z)
- Maj(x, y, z) = (x ∧ y) ⊕ (x ∧ z) ⊕ (y ∧ z)
- Σ₀(x) = ROTR²(x) ⊕ ROTR¹³(x) ⊕ ROTR²²(x)
- Σ₁(x) = ROTR⁶(x) ⊕ ROTR¹¹(x) ⊕ ROTR²⁵(x)
- σ₀(x) = ROTR⁷(x) ⊕ ROTR¹⁸(x) ⊕ SHR³(x)
- σ₁(x) = ROTR¹⁷(x) ⊕ ROTR¹⁹(x) ⊕ SHR¹⁰(x)

Trong đó:
- ROTR^n(x) là phép xoay vòng x sang phải n bit
- SHR^n(x) là phép dịch x sang phải n bit
- ∧ là phép AND bit
- ⊕ là phép XOR bit
- ¬ là phép NOT bit

## 3. Quy trình mã hóa SHA-256

### 3.1. Tiền xử lý
1. **Đệm dữ liệu**: Thêm bit '1' vào cuối dữ liệu, sau đó thêm các bit '0' cho đến khi độ dài dữ liệu bằng 448 mod 512. Cuối cùng, thêm 64 bit biểu diễn độ dài ban đầu của dữ liệu.
2. **Phân đoạn**: Chia dữ liệu thành các khối 512 bit.

### 3.2. Vòng lặp nén
Với mỗi khối 512 bit:
1. Chia khối thành 16 từ 32-bit (W₀ đến W₁₅)
2. Mở rộng 16 từ thành 64 từ bằng cách:
   W_t = σ₁(W_{t-2}) + W_{t-7} + σ₀(W_{t-15}) + W_{t-16} với 16 ≤ t ≤ 63
3. Khởi tạo 8 biến a, b, c, d, e, f, g, h với các giá trị băm trung gian
4. Thực hiện 64 vòng lặp, mỗi vòng cập nhật các biến này

### 3.3. Cập nhật giá trị băm trung gian
Sau khi xử lý mỗi khối, giá trị băm trung gian được cập nhật bằng cách cộng các biến a, b, c, d, e, f, g, h với giá trị trước đó.

### 3.4. Giá trị băm cuối cùng
Sau khi xử lý tất cả các khối, giá trị băm cuối cùng là sự nối của 8 giá trị 32-bit H₀ đến H₇.

## 4. Ưu điểm của SHA-256

1. **Độ an toàn cao**: Hiện tại chưa có phương pháp hiệu quả nào để tạo ra va chạm (collision) cho SHA-256.
2. **Tính bất khả đảo**: Không thể từ giá trị băm khôi phục lại dữ liệu gốc.
3. **Tính nhạy**: Thay đổi nhỏ trong dữ liệu đầu vào sẽ dẫn đến thay đổi lớn trong giá trị băm đầu ra (hiệu ứng tuyết lở).
4. **Độ phức tạp thời gian**: Tốc độ xử lý hiệu quả cho hầu hết các ứng dụng.

## 5. Ứng dụng thực tế

### 5.1. Trong lĩnh vực bảo mật
- **Lưu trữ mật khẩu**: Băm mật khẩu trước khi lưu trữ (thường kết hợp với salt)
- **Chữ ký số**: Trong các giao thức chứng thực và xác thực
- **Chứng chỉ SSL/TLS**: Xác thực tính toàn vẹn của dữ liệu trong giao thức HTTPS
- **Kiểm tra tính toàn vẹn**: Xác minh rằng file không bị thay đổi sau khi tải xuống

### 5.2. Trong blockchain và tiền mã hóa
- **Bitcoin**: Sử dụng SHA-256 trong quá trình đào coin và xác thực giao dịch
- **Bằng chứng công việc (Proof-of-Work)**: Tìm kiếm các giá trị băm đặc biệt trong quy trình khai thác

### 5.3. Trong cơ sở dữ liệu
- **Cấu trúc dữ liệu Merkle Tree**: Cho phép kiểm tra hiệu quả tính toàn vẹn của dữ liệu lớn
- **Lập chỉ mục**: Tối ưu hóa việc tìm kiếm và truy xuất dữ liệu

## 6. So sánh với các thuật toán băm khác

| Thuật toán | Độ dài đầu ra (bit) | Tốc độ | Mức độ an toàn hiện tại |
|------------|---------------------|--------|------------------------|
| MD5        | 128                 | Nhanh  | Không an toàn          |
| SHA-1      | 160                 | Nhanh  | Không an toàn          |
| SHA-256    | 256                 | Trung bình | An toàn            |
| SHA-384    | 384                 | Chậm hơn | An toàn              |
| SHA-512    | 512                 | Chậm hơn | An toàn              |
| SHA-3-256  | 256                 | Chậm hơn | An toàn              |

## 7. Hướng phát triển và những thách thức

### 7.1. Thách thức từ máy tính lượng tử
Máy tính lượng tử có tiềm năng làm giảm đáng kể độ an toàn của các thuật toán băm hiện tại thông qua thuật toán Grover, mặc dù tác động này không nghiêm trọng như đối với các hệ thống mật mã khác.

### 7.2. Họ SHA-3
SHA-3 đã được phát triển như một giải pháp thay thế cho SHA-2 trong trường hợp SHA-2 bị phá vỡ. Tuy nhiên, SHA-256 vẫn được coi là an toàn và được sử dụng rộng rãi.

## 8. Kết luận

SHA-256 là một thuật toán băm mạnh mẽ và đáng tin cậy, đóng vai trò quan trọng trong nhiều ứng dụng bảo mật hiện đại. Mặc dù có các thuật toán mới hơn như SHA-3, SHA-256 vẫn được sử dụng rộng rãi do sự cân bằng tốt giữa hiệu suất và bảo mật. Trong tương lai gần, SHA-256 dự kiến sẽ tiếp tục là một tiêu chuẩn quan trọng trong lĩnh vực bảo mật thông tin và mật mã học.
