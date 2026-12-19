// ZMax özgün PHP zararlı/gizlenmiş yükleyici kuralları (BSD-3 uyumlu, kendi yazımımız).
rule ZMAX_PHP_Encrypted_Loader_Eval
{
    meta:
        severity = "critical"
        description = "Sifreli yukleyici: coz (base64/openssl/XOR/gzip) ve eval ile calistir"
    strings:
        $eval = /eval\s*\(/ nocase
        $dec1 = "openssl_decrypt" nocase
        $dec2 = "base64_decode" nocase
        $dec3 = "gzinflate" nocase
        $dec4 = "gzuncompress" nocase
        $xor  = /chr\s*\(\s*ord\s*\([^)]*\)\s*\^\s*ord\s*\(/ nocase
        $tamper = /die\s*\(\s*['"]Tamper/ nocase
    condition:
        $eval and (
            ($xor and 2 of ($dec*)) or
            ($dec1 and $dec2 and 1 of ($dec3,$dec4)) or
            $tamper
        )
}

rule ZMAX_PHP_Eval_Of_Decoded_Payload
{
    meta:
        severity = "high"
        description = "eval/assert ile cozulmus veya sikistirilmis yukun calistirilmasi"
    strings:
        $a = /eval\s*\(\s*(gzinflate|gzuncompress|gzdecode|base64_decode|str_rot13|convert_uudecode)\s*\(/ nocase
        $b = /assert\s*\(\s*(gzinflate|base64_decode|str_rot13)\s*\(/ nocase
        $c = /preg_replace\s*\(\s*['"]\/[^'"]*\/e['"]/ nocase
        $d = /create_function\s*\(\s*['"]{2}\s*,\s*(base64_decode|gzinflate)/ nocase
    condition:
        any of them
}

rule ZMAX_PHP_Webshell_Request_Exec
{
    meta:
        severity = "critical"
        description = "Istek parametresinden komut/kod calistiran webshell"
    strings:
        $fn = /\b(system|shell_exec|passthru|exec|popen|proc_open|eval|assert)\s*\(\s*\$_(GET|POST|REQUEST|COOKIE)/ nocase
        $fn2 = /\b(system|shell_exec|passthru|exec)\s*\(\s*(base64_decode|stripslashes)\s*\(\s*\$_(GET|POST|REQUEST|COOKIE)/ nocase
        $var = /\$\{?\s*\$_(GET|POST|REQUEST|COOKIE)\s*\[[^\]]+\]\s*\}?\s*\(/ nocase
    condition:
        any of them
}

rule ZMAX_PHP_Dynamic_Function_Obfuscation
{
    meta:
        severity = "high"
        description = "Degisken fonksiyon adi ile gizlenmis cagri ve cok sayida chr/hex birlestirme"
    strings:
        $chr = /chr\s*\(\s*\d+\s*\)\s*\.\s*chr\s*\(\s*\d+\s*\)\s*\.\s*chr\s*\(\s*\d+\s*\)/ nocase
        $hex = /(\\x[0-9a-f]{2}){12,}/ nocase
        $call = /\$[a-z_][a-z0-9_]*\s*=\s*['"](eval|assert|system|shell_exec|passthru)['"]\s*;\s*\$[a-z_][a-z0-9_]*\s*\(/ nocase
    condition:
        any of them
}

rule ZMAX_PHP_Large_Encoded_Blob_With_Eval
{
    meta:
        severity = "high"
        description = "Cok uzun base64 benzeri veri blogu ve eval/call_user_func ile calistirma"
    strings:
        $blob = /['"][A-Za-z0-9+\/=]{300,}['"]/
        $run1 = /eval\s*\(/ nocase
        $run2 = "call_user_func" nocase
    condition:
        $blob and 1 of ($run*)
}
