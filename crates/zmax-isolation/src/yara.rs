//! # YARA Motoru (yara-x)
//!
//! Saf Rust `yara-x` ile `.yar` / `.yara` kurallarını derler ve içerik üzerinde tarar.
//! Yerleşik kurallar `rules/` klasöründen derleme zamanında gömülür; ek kurallar
//! çalışma zamanında bir dizinden yüklenebilir. Kural `meta` alanları:
//! `severity` (`low|medium|high|critical`) ve `description`.

use crate::malware::{SignatureMatch, ThreatSeverity};
use std::fs;
use std::path::Path;
use std::sync::Arc;

const BUILTIN_RULES: &[(&str, &str)] = &[(
    "zmax_php_loader.yar",
    include_str!("../rules/zmax_php_loader.yar"),
)];

/// Derlenmiş YARA kural kümesi.
#[derive(Clone)]
pub struct YaraEngine {
    rules: Arc<yara_x::Rules>,
    rule_count: usize,
}

impl std::fmt::Debug for YaraEngine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("YaraEngine")
            .field("rule_count", &self.rule_count)
            .finish()
    }
}

fn parse_severity(s: &str) -> ThreatSeverity {
    match s.to_ascii_lowercase().as_str() {
        "critical" => ThreatSeverity::Critical,
        "high" => ThreatSeverity::High,
        "medium" => ThreatSeverity::Medium,
        _ => ThreatSeverity::Low,
    }
}

impl YaraEngine {
    /// Yalnız yerleşik kurallarla motor kurar.
    pub fn builtin() -> Result<Self, String> {
        Self::build(&[], None)
    }

    /// Yerleşik kurallar + verilen dizindeki `.yar`/`.yara` dosyalarıyla motor kurar.
    pub fn with_rules_dir(dir: &Path) -> Result<Self, String> {
        Self::build(&[], Some(dir))
    }

    fn build(extra: &[(String, String)], dir: Option<&Path>) -> Result<Self, String> {
        let mut compiler = yara_x::Compiler::new();
        for (name, src) in BUILTIN_RULES {
            compiler
                .add_source(yara_x::SourceCode::from(*src).with_origin(*name))
                .map_err(|e| format!("Yerleşik YARA kuralı derlenemedi ({}): {}", name, e))?;
        }
        for (name, src) in extra {
            compiler
                .add_source(yara_x::SourceCode::from(src.as_str()).with_origin(name.as_str()))
                .map_err(|e| format!("YARA kuralı derlenemedi ({}): {}", name, e))?;
        }
        if let Some(dir) = dir {
            let rd = fs::read_dir(dir)
                .map_err(|e| format!("YARA kural dizini okunamadı ({}): {}", dir.display(), e))?;
            let mut files: Vec<_> = rd
                .filter_map(|e| e.ok())
                .map(|e| e.path())
                .filter(|p| {
                    p.extension()
                        .and_then(|x| x.to_str())
                        .map(|x| x.eq_ignore_ascii_case("yar") || x.eq_ignore_ascii_case("yara"))
                        .unwrap_or(false)
                })
                .collect();
            files.sort();
            for p in files {
                let src = fs::read_to_string(&p)
                    .map_err(|e| format!("YARA kuralı okunamadı ({}): {}", p.display(), e))?;
                compiler
                    .add_source(
                        yara_x::SourceCode::from(src.as_str())
                            .with_origin(p.display().to_string()),
                    )
                    .map_err(|e| format!("YARA kuralı derlenemedi ({}): {}", p.display(), e))?;
            }
        }
        let rules = compiler.build();
        let rule_count = rules.iter().count();
        Ok(Self {
            rules: Arc::new(rules),
            rule_count,
        })
    }

    /// Yüklü kural sayısı.
    pub fn rule_count(&self) -> usize {
        self.rule_count
    }

    /// Ham baytları tarar; eşleşen her kural için bir `SignatureMatch` döner.
    pub fn scan_bytes(&self, data: &[u8]) -> Vec<SignatureMatch> {
        let mut scanner = yara_x::Scanner::new(&self.rules);
        let Ok(results) = scanner.scan(data) else {
            return Vec::new();
        };
        results
            .matching_rules()
            .map(|r| {
                let mut sev = ThreatSeverity::High;
                let mut desc = String::new();
                for (k, v) in r.metadata() {
                    match (k, v) {
                        ("severity", yara_x::MetaValue::String(s)) => sev = parse_severity(s),
                        ("description", yara_x::MetaValue::String(s)) => desc = s.to_string(),
                        _ => {}
                    }
                }
                SignatureMatch {
                    signature_id: format!("YARA:{}", r.identifier()),
                    signature_name: r.identifier().to_string(),
                    severity: sev,
                    description: desc,
                }
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builtin_rules_compile() {
        let e = YaraEngine::builtin().unwrap();
        assert!(e.rule_count() >= 5);
    }

    #[test]
    fn encrypted_loader_is_detected() {
        let e = YaraEngine::builtin().unwrap();
        let sample = r#"<?php
$_b=function($x){return base64_decode($x);};
$_x=function($x,$y){$r='';for($i=0;$i<strlen($x);$i++){$r.=chr(ord($x[$i])^ord($y[$i%8]));}return $r;};
$d2=openssl_decrypt($a,'aes-256-gcm',$k);
$d4=@gzuncompress($d3)?:@gzinflate(substr($d3,2));
if(hash('sha256',$d6,true)!==$c)die('Tamper!');
call_user_func(function($c){eval(trim($c));},$dc);"#;
        let m = e.scan_bytes(sample.as_bytes());
        assert!(m.iter().any(|x| x.signature_name == "ZMAX_PHP_Encrypted_Loader_Eval"));
        assert!(m.iter().any(|x| x.severity == ThreatSeverity::Critical));
    }

    #[test]
    fn clean_php_is_not_flagged() {
        let e = YaraEngine::builtin().unwrap();
        let clean = b"<?php\necho htmlspecialchars($_GET['q'] ?? '');\n$x = base64_encode('a');\n";
        assert!(e.scan_bytes(clean).is_empty());
    }

    #[test]
    fn real_xip_if_present() {
        let p = std::env::var("ZMAX_XIP_SAMPLE").unwrap_or_default();
        if p.is_empty() {
            return;
        }
        let data = std::fs::read(&p).unwrap();
        let e = YaraEngine::builtin().unwrap();
        let m = e.scan_bytes(&data);
        eprintln!("XIP eşleşmeleri: {:?}", m.iter().map(|x| &x.signature_name).collect::<Vec<_>>());
        assert!(!m.is_empty());
    }
}
