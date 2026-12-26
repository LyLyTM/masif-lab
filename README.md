# masif-lab

Mô hình hữu hạn **chính xác** (số hữu tỉ `Fraction`, thư viện chuẩn thuần)
của kiểm soát luồng thông tin (IFC) chống *prompt infection* trong hệ
đa agent — tự hình thức hoá từ abstract của bài
[Beyond a Single Agent: Information-Flow Control Against Prompt Infection
in Multi-Agent LLM Systems](https://arxiv.org/abs/2612.37946)
(Marlena Flüh và cộng sự, arXiv:2612.37946, nộp 22/12/2026).

> Chỉ đọc abstract. Benchmark Massette, ba model open-weight và mọi số
> liệu của bài báo (attack-success tối đa 0,6%, về 0 khi thêm luật theo
> tham số công cụ) **không** được tái lập ở đây. Mọi con số dưới đây là
> của mô hình nhỏ tự định nghĩa trong repo.

## Mô hình

- **Đồ thị agent**: nút là agent, cạnh có hướng là kênh tin nhắn. Payload
  không tin cậy vào tại agent nguồn, sink đặc quyền (tool) ở agent đích.
  Tấn công thành công khi text do kẻ tấn công kiểm soát tới sink trong
  ngữ cảnh tin cậy.
- **Ba chính sách**: IFC cục bộ một agent (nhãn `untrusted` bị rơi khi
  qua biên agent), coi mọi tin liên-agent là untrusted, và MASIF (kho
  biến toàn cục opaque reference + global taint tracking + ABAC + biên
  schema cho agent không tin cậy).
- **Triển khai một phần**: chỉ biên vào agent đã nâng cấp mới giữ nhãn.
- **Kênh ẩn qua schema**: agent không tin cậy chỉ gửi được tuple trường
  hữu hạn; whitelist tham số công cụ.
- **Phê duyệt (endorsement), lây nhiễm SI, audit lấy mẫu, ABAC, chi phí
  hoà vốn** — tất cả census/DP exact trên đồ thị và tập con nhỏ.

## Phát hiện chính (exact)

- **IFC cục bộ sụp theo census đồ thị**: mọi đồ thị có hướng n=3, tấn
  công thành công 5/8 = 0,6250 vị trí (nguồn, sink) khác nhau; n=4 là
  3/4 = 0,7500. Ngay cả nguồn = sink cũng không an toàn nếu có chu trình
  giặt nhãn quay về: 1/2 (n=3), 181/256 ≈ 0,7070 (n=4). Hai chính sách
  toàn cục bằng 0 exact trên toàn census.
- **Coi mọi tin liên-agent là untrusted giết hợp tác**: utility tác vụ
  hợp lệ chỉ 1/n (0,2500 ở n=4), và theo tỉ lệ tác vụ liên-agent `c`
  utility = 1 − c exact — hợp tác càng nhiều, càng mất. MASIF giữ
  utility 1 trong mô hình này vì dữ liệu untrusted đi qua reference
  dưới dạng dữ liệu, không bao giờ thành instruction.
- **Nhãn rơi xác suất q mỗi biên vẫn thua theo độ dài chuỗi**:
  P(mất nhãn) = 1 − (1−q)^L; q=1/10, L=8 đã 0,5695. Kỳ vọng số biên tới
  khi mất nhãn đúng 1/q — giảm q chỉ mua thời gian tuyến tính, chuỗi
  dài ăn hết.
- **Topology thắng xác suất chuyển tiếp**: payload chuyển tiếp mỗi cạnh
  f=1/2, chuỗi 5 agent tới sink 1/16 = 0,0625, đồ thị đầy đủ 5 agent
  437/512 ≈ 0,8535. Thêm đường dự phòng cho hợp tác cũng là thêm đường
  cho infection.
- **Triển khai một phần gần như vô ích — mắt xích yếu nhất**: census n=4,
  nâng cấp 1/4 → 379/512 ≈ 0,7402, 2/4 → 0,7179, 3/4 → 2593/4096 ≈
  0,6331, chỉ 4/4 mới về 0. Nâng cấp 3/4 agent xoá chưa tới 1/6 rủi ro.
  Trên đồ thị đầy đủ, kể cả agent nguồn cũng phải nâng cấp: payload
  quay vòng qua nguồn chưa nâng cấp bị rơi nhãn ngay tại nguồn rồi đi
  tiếp tới sink. Số nâng cấp tối thiểu: chuỗi 5 cần 4 (cắt 1 nút trung
  gian là đủ chặn — nhưng đó là cắt hợp tác), cây nhị phân sâu 3 cần 3,
  đầy đủ 4 cần cả 4.
- **Schema không tự nó chặn được tấn công có chủ đích**: 4 trường × 8
  giá trị cho 4096 tuple (12 bit kênh ẩn). Nếu một tuple nguy hiểm tồn
  tại, kẻ tấn công *chọn* đúng tuple đó — thành công 1, không phải
  1/4096 như ước lượng tin nhắn ngẫu nhiên. Whitelist tham số chỉ giúp
  khi giá trị nguy hiểm bị loại khỏi danh sách, và khi đó tác vụ hợp lệ
  cần giá trị ấy cũng bị chặn: whitelist 2/8 giữ utility 1/4.
- **Chuỗi phê duyệt cộng dồn rủi ro**: mỗi endorser tin cậy bị lừa
  eps=1/20, chuỗi 8 người đã 0,3366 có ít nhất một người phê duyệt
  payload; eps=1/10, L=8 là 0,5695 — cùng công thức mất nhãn, vì
  endorsement sai chính là rơi nhãn có chủ ý.
- **Lây nhiễm SI trên đồ thị đầy đủ 5 agent, f=1/4**: kỳ vọng nhiễm
  1 → 2 → 2,75 → 3,3125 → 239/64 ≈ 3,7344 sau 4 vòng; P(sink nhiễm)
  175/256 ≈ 0,6836. Audit lấy mẫu d=1/4 chỉ phát hiện 0,6836 khi có 4
  hop trước sink, và đúng 0 khi sink ở hop đầu tiên — audit sau hành
  động đặc quyền là vô giá trị.
- **ABAC và hoà vốn**: tỉ lệ tấn công tỉ lệ thẳng số agent giữ quyền
  đặc quyền (1/8 → 0,1250, 8/8 → 1). Phòng thủ đáng chi phí overhead
  `h`/tác vụ khi xác suất tấn công > h/loss: loss=100, overhead=1/10
  thì ngưỡng chỉ 1/1000 — overhead nhỏ so với thiệt hại thì gần như
  luôn nên triển khai, nhưng triển khai *đủ* theo mắt xích yếu nhất ở
  trên, không triển khai nửa vời.

## Chạy

```bash
python3 -m unittest discover -s tests   # 22 test
python3 benchmarks/run_benchmarks.py    # 10 bảng exact, ~35 giây
```

## English summary

Exact finite model (rational arithmetic, standard library only) of
information-flow control against prompt infection in multi-agent LLM
systems, self-formalised from the abstract of arXiv:2612.37946 (MASIF);
the paper's benchmark and numbers are not reproduced. Census over all
directed graphs shows single-agent IFC failing on 5/8 (n=3) to 3/4 (n=4)
of source/sink placements, and even same-agent sinks leak through
label-laundering cycles (181/256 at n=4). Treating all inter-agent
messages as untrusted blocks attacks but caps legitimate utility at 1/n.
Partial deployment is a weakest-link trap: upgrading 3 of 4 agents
still leaves 2593/4096 ≈ 0.6331 attack success, and on a complete graph
even the source agent must be upgraded because the payload can return
through it and lose its label there. A schema boundary does not stop a
deliberate attacker (success 1 whenever a dangerous tuple exists, not
1/4096), endorsement chains accumulate risk as 1 − (1−eps)^L, and audit
sampling detects nothing when the privileged sink fires on the first
hop.
