# CTF Write-up: FIA PC07 (Entrance Exam)

* **Thể loại (Category):** Digital Forensics
* **Độ khó / Điểm số:** Medium / 100 pts
* **Mô tả:** Tiến hành điều tra máy tính của `fia_member47` đột nhập vào CLB FPT Information Assurance (FIA) để đánh cắp đề thi đầu vào.

---

## I. Tổng quan 

Sau khi mount image ổ cứng của (user `fia_member47`) bằng FTK Imager, cấu trúc thư mục người dùng cho thấy các khu vực đáng chú ý gồm: `Desktop`, `Documents`, `Downloads`, `Pictures` và `AppData`.

* Trên `Desktop`, phát hiện một tệp nén nghi vấn mang tên `FIA_Entrance_Exam_Leaked.rar` đang được đặt mật khẩu bảo vệ.

![Ảnh minh họa](gen.png)
---

## II. Phân tích chi tiết và bằng chứng kỹ thuật

### 1. Mảnh (Thư mục `Documents`)

Kiểm tra thư mục `Documents`, phát hiện một tệp tin có tên khá lạc quẻ là `matcha_recipe.txt`.

* **Phân tích định dạng tệp:** Mở tệp bằng trình chỉnh sửa Hex (HxD), nhận thấy phần Header có chứa chuỗi ASCII `IHDR` — đây là chunk đặc trưng của định dạng ảnh **PNG**. Tuy nhiên, 8 bytes đầu tiên (Magic Bytes) của tệp đã bị ghi đè thành toàn bộ byte `00` nhằm làm hỏng cấu trúc tệp.
![Ảnh minh họa](flag2_1.png)
* **Khôi phục:** Tiến hành sửa 8 bytes đầu thành Magic Bytes chuẩn của định dạng PNG:
  ```text
  89 50 4E 47 0D 0A 1A 0A
  ```
  ![Ảnh minh họa](flag2_2.png)
* **Kết quả:** Lưu lại tệp dưới phần mở rộng `.png` và mở lên, thu được nội dung mảnh ghép thứ hai của mật khẩu:
  ```text
  part 2/3: y0u_g0t_th3_0c34n
  ```
  ![alt text](flag2_final.png)

---

### 2. Mảnh ghép thứ ba (Phân tích lưu lượng mạng trong `AppData`)

Đào sâu vào các thư mục con trong `AppData`, phát hiện một tệp bắt gói tin mạng mang tên `conversation.pcapng`.

* **Phân tích bằng Wireshark:** 
  * Kiểm tra thống kê giao thức (*Statistics -> Protocol Hierarchy*), nhận thấy hơn 90% lưu lượng là dữ liệu **VoIP (SIP/RTP)**.
  * Lọc theo giao thức `sip` (*Telephony -> VoIP Calls*), phát hiện 3 cuộc gọi được thực hiện từ `FIAgent007` (`192.168.10.107`), trong đó có 2 cuộc gọi hoàn tất (`COMPLETED`) tới `"Matcha Heaven"` và `"Mr. Robot"`.
Sau khi kiểm tra **Protocol Hierarchy** trong Wireshark, lưu lượng VoIP chiếm hơn 90% tổng gói tin. Lọc theo giao thức SIP ghi nhận 3 phiên cuộc gọi:

| Start Time | Stop Time | Initial Speaker | From | To | Protocol | Duration | Packets | State | Comments |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `309.600000` | `347.723500` | `192.168.10.107` | `"FIAgent007" <sip:107@192.168.10.5>` | `"Matcha Heaven" <sip:0283999@192.168.10.5>` | SIP | `00:00:38` | `7` | COMPLETED | INVITE 200 |
| `1329.600000` | `1336.682000` | `192.168.10.107` | `"FIAgent007" <sip:107@192.168.10.5>` | `"Mr. Robot" <sip:1337@192.168.10.5>` | SIP | `00:00:07` | `5` | REJECTED | INVITE 486 |
| `1379.600000` | `1518.353875` | `192.168.10.107` | `"FIAgent007" <sip:107@192.168.10.5>` | `"Mr. Robot" <sip:1337@192.168.10.5>` | SIP | `00:02:18` | `7` | COMPLETED | INVITE 200 |
* **RTP Streams:**
  * **Cuộc gọi 1 (tới Matcha Heaven):** Nội dung xoay quanh việc đặt một ly *iced coconut matcha, 50% sugar* dưới tên *007* (chi tiết gợi ý về danh tính)
  * **Cuộc gọi 2 (tới Mr. Robot):** *007* xác nhận đã lấy cắp toàn bộ 13 thử thách của đề thi,chú ý cụm từ  `"The real final part is"` `fia_member47` cũng tiết lộ đã đổi mảnh ghép thứ 3 từ cụm từ cũ sang một cụm từ mới viết thường toàn bộ, nối với nhau bằng dấu gạch dưới (`_`) và đánh vần từng chữ cái: `C-O-N-T-R-O-L _ I-S _ A-N _ I-L-L-U-S-I-O-N`.

* **Kết quả:** 
  ```text
  part 3/3: control_is_an_illusion
  ```

---

### 3. Loại trừ manh mối nhiễu & Truy vết lịch sử trình duyệt

* **Kiểm tra thư mục `Pictures` & Tệp âm thanh:**
  * Tệp ảnh `FIA SECRET` có chứa trường metadata `[IPTC] Special Instructions` bắt đầu bằng `FBMD...` (định danh metadata đặc trưng của hình ảnh tải từ Facebook), không chứa dữ liệu ẩn hay steganography hữu ích.
  * Các tệp âm thanh khác trong ổ đĩa chỉ mang tính chất gây nhiễu (troll).

* **Phân tích lịch sử trình duyệt Microsoft Edge:**
  * Truy xuất tệp cơ sở dữ liệu lịch sử duyệt web của Edge tại đường dẫn:
    ```text
    \Users\fia_member47\AppData\Local\Microsoft\Edge\User Data\Default\History
    ```
  * Sao chép tệp ra thư mục làm việc (`h.db`) và dùng `sqlite3` truy vấn 100 URL truy cập gần nhất:
    ```bash
    sqlite3 "$HOME\h.db" "SELECT datetime(last_visit_time/1000000-11644473600,'unixepoch'), title, url FROM urls ORDER BY last_visit_time DESC LIMIT 100;"
    ```
  * **Kết quả truy vấn:** ` đã truy cập vào tài khoản GitHub cá nhân có username là **`FIAgent007`** (`https://github.com/FIAgent007`).
   ![Ảnh minh họa](flag1_1.png)

### 4. OSINT trên GitHub

Truy cập trang GitHub của `FIAgent007`, phát hiện 3 repositories công khai: `todolist`, `flag_leak`, và `notes`.

1. **Repository `flag_leak`:** Chứa tệp `README.md` với nội dung `FIA{you_find_this_flag_congratulations_you_are_now_FIA_member}`.
2. **Repository `todolist`:** Tệp `5things.md` liệt kê danh sách việc cần làm trong ngày, trong đó có dòng: *"push the first piece somewhere safe"* (đẩy mảnh ghép đầu tiên lên một nơi an toàn). push -> gợi ý về hành động pushs, liên quan đến commit trong Github. 
Trong đó có repositories notes có hẳn 4 commits. 
Phát hiện 1 commit "oops, should not upload here.." mặc dù phiên bản mới nhất là "not thing interesting",
**Repository `notes`:** Kiểm tra lịch sử commit (tại commit `94f4561`), phát hiện tệp `backup.txt` từng được đẩy lên chứa mảnh ghép đầu tiên:
   ```text
   part 1/3: w3lc0m3_t0_f14
   ```
 thêm vào đó
*"safe"* -> có 1 tệp có mật khẩu trong file ```.rar```, nội dung có 1 file âm thanh chúc mừng, có thể đây là final round. 

## III. Tổng hợp flag 

Ghép nối 3 mảnh ghép tìm được theo đúng thứ tự, ta thu được mật khẩu hoàn chỉnh để giải nén tệp `FIA_Entrance_Exam_Leaked.rar` trên Desktop:

* **Part 1/3:** `w3lc0m3_t0_f14`
* **Part 2/3:** `y0u_g0t_th3_0c34n`
* **Part 3/3:** `control_is_an_illusion`
* **flag_leak:**  `FIA{you_find_this_flag_congratulations_you_are_now_FIA_member}` ``
```
(flag đánh lừa, khi thử vào file thì sai mật khẩu, nhưng sẽ biết rằng flag có định dạng FIA{...}) 
```
**Master Key hoàn chỉnh:**
```text
FIA{w3lc0m3_t0_f14_y0u_g0t_th3_0c34n_control_is_an_illusion}
```

Sử dụng mật khẩu trên để giải nén tệp `FIA_Entrance_Exam_Leaked.rar` thành công và mở tệp bên trong, ta thu được Flag chính thức của toàn bộ đề bài. 

> **Flag:** `FIA{w3lc0m3_t0_f14_y0u_g0t_th3_0c34n_control_is_an_illusion}`

kết quả sau khi mở file giải nén là một audio tiếng Nhật, nội dung được dịch như sau:
 ```
 Hể... dù chỉ mới là học sinh năm nhất nhưng cũng khá lắm chứ nhỉ.

Cứ tưởng giữa đường bị lạc sẽ khóc nhè mất thôi, thế mà lại tìm ra được flag xịn thật đấy nhỉ. 

Ngoan nào, ngoan nào. Chị đây sẽ đặc biệt khen thưởng cho em thật nhiều nhé. Chúc mừng em, cô/cậu hậu bối đáng yêu.
```
> **thesis** `thank for you reading.`
