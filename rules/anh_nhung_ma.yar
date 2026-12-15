/*
  Luật YARA khởi đầu cho lớp 1. Chỉ là bộ luật mẫu để kiểm thử đường ống,
  cần bổ sung dần trong tuần 4 dựa trên mẫu thu được.
*/

private rule LaAnh
{
    condition:
        uint16be(0) == 0xFFD8 or uint32be(0) == 0x89504E47 or
        uint32be(0) == 0x47494638 or uint16be(0) == 0x424D
}

rule Anh_ChuaTepPE
{
    meta:
        mo_ta = "Ảnh chứa tệp thực thi Windows (PE) ở sau phần đầu tệp"
    strings:
        $mz = "MZ"
        $pe = "PE\x00\x00"
        $dos = "This program cannot be run in DOS mode"
    condition:
        LaAnh and ($dos or (for any i in (1..#mz): ($pe in (@mz[i]..@mz[i]+1024)))) and @mz[1] > 16
}

rule Anh_ChuaScript
{
    meta:
        mo_ta = "Ảnh chứa thẻ script/HTML hoặc mã PHP"
    strings:
        $s1 = "<script" nocase
        $s2 = "<?php" nocase
        $s3 = "<iframe" nocase
    condition:
        LaAnh and any of them
}

rule Anh_ChuaPowerShell
{
    meta:
        mo_ta = "Ảnh chứa lệnh PowerShell thường dùng để tải/chạy mã"
    strings:
        $p1 = "powershell" nocase
        $p2 = "FromBase64String" nocase
        $p3 = "Invoke-Expression" nocase
        $p4 = "DownloadString" nocase
    condition:
        LaAnh and 2 of them
}

rule Anh_ChuaEICAR
{
    meta:
        mo_ta = "Ảnh chứa chuỗi kiểm thử EICAR (payload vô hại dùng để kiểm thử)"
    strings:
        $e = "EICAR-STANDARD-ANTIVIRUS-TEST-FILE"
    condition:
        LaAnh and $e
}
