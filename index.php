<?php
declare(strict_types=1);

/**
 * NeonMail — Single-File Modern Webmail (Gmail-like PWA)
 * PHP 8.1 - 8.5 compatible, zero external dependencies (pure-PHP IMAP4rev1 + SMTP + MIME).
 * Deployable as a single index.php file with CORS support.
 */

// Prevent stray PHP warnings/notices from corrupting JSON or binary output (e.g. when display_errors=On)
@ini_set('display_errors', '0');
@ini_set('html_errors', '0');
error_reporting(E_ALL);

// ============================================================================
// 0. Server Configuration
// ============================================================================
// 内部ネットワーク / プライベートIP / localhost のメールサーバーへ接続を許可する場合は true に変更
// （環境変数 NEONMAIL_ALLOW_PRIVATE_NETWORK=1 でも有効化可能。公開サーバーでは Basic 認証や IP 制限の併用を推奨）
if (!defined('NM_ALLOW_PRIVATE_NETWORK')) {
    $nmEnvAllowPrivate = getenv('NEONMAIL_ALLOW_PRIVATE_NETWORK');
    define(
        'NM_ALLOW_PRIVATE_NETWORK',
        $nmEnvAllowPrivate !== false
            ? in_array(strtolower(trim((string)$nmEnvAllowPrivate)), ['1', 'true', 'yes', 'on'], true)
            : false
    );
}

// ============================================================================
// 1. CORS & Security Headers
// ============================================================================
header('Access-Control-Allow-Origin: *');
header('Access-Control-Allow-Methods: GET, POST, OPTIONS');
header('Access-Control-Allow-Headers: Content-Type, Authorization, X-Requested-With');
header('Access-Control-Max-Age: 86400');
header('X-Content-Type-Options: nosniff');
header('Referrer-Policy: no-referrer');
header('Permissions-Policy: geolocation=(), microphone=(), camera=(), payment=()');

if (strtoupper($_SERVER['REQUEST_METHOD'] ?? 'GET') === 'OPTIONS') {
    http_response_code(204);
    exit;
}

// ============================================================================
// 2. Utility Helpers
// ============================================================================
function nm_is_https(): bool
{
    if (!empty($_SERVER['HTTPS']) && strtolower((string)$_SERVER['HTTPS']) !== 'off') {
        return true;
    }
    if (strtolower((string)($_SERVER['HTTP_X_FORWARDED_PROTO'] ?? '')) === 'https') {
        return true;
    }
    if (strtolower((string)($_SERVER['HTTP_X_FORWARDED_SSL'] ?? '')) === 'on') {
        return true;
    }
    if ((string)($_SERVER['SERVER_PORT'] ?? '') === '443') {
        return true;
    }
    return false;
}

function nm_base_url(): string
{
    $scheme = nm_is_https() ? 'https' : 'http';
    $rawHost = (string)($_SERVER['HTTP_HOST'] ?? $_SERVER['SERVER_NAME'] ?? 'localhost');
    // Guard against Host header injection
    $host = preg_match('/^[a-zA-Z0-9.\-:\[\]]{1,253}$/', $rawHost) ? $rawHost : 'localhost';
    $uriPath = (string)(parse_url((string)($_SERVER['REQUEST_URI'] ?? '/'), PHP_URL_PATH) ?: '/');
    // Normalize double slashes
    $uriPath = preg_replace('#/+#', '/', $uriPath) ?: '/';
    return $scheme . '://' . $host . $uriPath;
}

function nm_json_response(array $payload, int $status = 200): never
{
    http_response_code($status);
    header('Content-Type: application/json; charset=UTF-8');
    header('Cache-Control: no-store, no-cache, must-revalidate, private');
    header('Pragma: no-cache');
    header('X-Accel-Expires: 0');
    echo json_encode(
        $payload,
        JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE
    );
    exit;
}

function nm_parse_json_body(int $maxBytes = 26214400): array
{
    $raw = file_get_contents('php://input', false, null, 0, $maxBytes + 1);
    if ($raw === false || $raw === '') {
        return [];
    }
    if (strlen($raw) > $maxBytes) {
        throw new RuntimeException('リクエストサイズが大きすぎます（上限25MB）。', 413);
    }
    $decoded = json_decode($raw, true);
    if (!is_array($decoded)) {
        throw new InvalidArgumentException('不正なJSONリクエストです。', 400);
    }
    return $decoded;
}

// ============================================================================
// 3. DNS / PTR Resolution & SSRF Protection
// ============================================================================
final class NmDnsResolver
{
    private const BLOCKED_NON_MAIL_PORTS = [
        21, 22, 23, 53, 67, 68, 69, 80, 111, 135, 137, 138, 139, 161, 389, 443,
        445, 636, 1433, 1521, 2049, 2375, 2376, 3306, 3389, 5432, 5900, 6379,
        6443, 8080, 8443, 9000, 9200, 9300, 11211, 27017,
    ];

    public static function validateEmail(string $email): string
    {
        $email = trim($email);
        if ($email === '' || strlen($email) > 320 || preg_match('/[\r\n\0]/', $email)) {
            throw new InvalidArgumentException('メールアドレスの形式が正しくありません。');
        }
        $atPos = strrpos($email, '@');
        if ($atPos === false || $atPos === 0 || $atPos === strlen($email) - 1) {
            throw new InvalidArgumentException('メールアドレスの形式が正しくありません。');
        }
        return $email;
    }

    public static function isPrivateNetworkAllowed(): bool
    {
        return defined('NM_ALLOW_PRIVATE_NETWORK') && (bool)NM_ALLOW_PRIVATE_NETWORK;
    }

    public static function isAllowedIp(string $ip): bool
    {
        if (filter_var($ip, FILTER_VALIDATE_IP) === false) {
            return false;
        }
        if (self::isPrivateNetworkAllowed()) {
            return true;
        }
        return self::isPublicIp($ip);
    }

    public static function normalizeDomain(string $domain): string
    {
        $domain = trim(rtrim($domain, '.'));
        if ($domain === '' || strlen($domain) > 253 || preg_match('/[\r\n\0\s\/:@]/', $domain)) {
            throw new InvalidArgumentException('ドメイン名が不正です。');
        }
        if (function_exists('idn_to_ascii') && preg_match('/[^\x20-\x7E]/', $domain)) {
            $ascii = @idn_to_ascii($domain, IDNA_DEFAULT, INTL_IDNA_VARIANT_UTS46);
            if (is_string($ascii) && $ascii !== '') {
                $domain = $ascii;
            }
        }
        $domain = strtolower($domain);
        $pattern = self::isPrivateNetworkAllowed()
            ? '/^[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?)*$/'
            : '/^(?:[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/';
        if (!preg_match($pattern, $domain)) {
            throw new InvalidArgumentException('有効なドメイン名ではありません。');
        }
        return $domain;
    }

    public static function isPublicIp(string $ip): bool
    {
        if (filter_var($ip, FILTER_VALIDATE_IP) === false) {
            return false;
        }
        $packed = @inet_pton($ip);
        if ($packed === false) {
            return false;
        }

        if (strlen($packed) === 4) {
            // Standard private/reserved check + explicit CGNAT (100.64.0.0/10) & multicast/broadcast
            if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4 | FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) === false) {
                return false;
            }
            $b0 = ord($packed[0]);
            $b1 = ord($packed[1]);
            if ($b0 === 0 || $b0 === 127 || $b0 >= 224) {
                return false;
            }
            if ($b0 === 100 && ($b1 & 0xC0) === 64) {
                return false; // RFC 6598 CGNAT 100.64.0.0/10
            }
            if ($b0 === 169 && $b1 === 254) {
                return false; // Link-local / Cloud metadata
            }
            return true;
        }

        if (strlen($packed) === 16) {
            // Unwrap IPv4-mapped (::ffff:0:0/96) and IPv4-compatible (::/96) addresses
            $prefix12 = substr($packed, 0, 12);
            if ($prefix12 === "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\xff\xff" || $prefix12 === str_repeat("\x00", 12)) {
                $embeddedV4 = @inet_ntop(substr($packed, 12, 4));
                return is_string($embeddedV4) && self::isPublicIp($embeddedV4);
            }
            // Unwrap NAT64 well-known prefix (64:ff9b::/96)
            if ($prefix12 === "\x00\x64\xff\x9b\x00\x00\x00\x00\x00\x00\x00\x00") {
                $embeddedV4 = @inet_ntop(substr($packed, 12, 4));
                return is_string($embeddedV4) && self::isPublicIp($embeddedV4);
            }
            // Unwrap 6to4 (2002::/16)
            if ($packed[0] === "\x20" && $packed[1] === "\x02") {
                $embeddedV4 = @inet_ntop(substr($packed, 2, 4));
                return is_string($embeddedV4) && self::isPublicIp($embeddedV4);
            }
            // Reject Teredo (2001:0000::/32), Documentation (2001:db8::/32), Discard (0100::/64), Multicast (ff00::/8)
            if (substr($packed, 0, 4) === "\x20\x01\x00\x00" || substr($packed, 0, 4) === "\x20\x01\x0d\xb8") {
                return false;
            }
            if ($packed[0] === "\x01" && $packed[1] === "\x00" || $packed[0] === "\xff") {
                return false;
            }
            return filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6 | FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) !== false;
        }

        return false;
    }

    public static function ipToArpa(string $ip): ?string
    {
        if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false) {
            return implode('.', array_reverse(explode('.', $ip))) . '.in-addr.arpa';
        }
        if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) !== false) {
            $packed = @inet_pton($ip);
            if ($packed === false) {
                return null;
            }
            $hex = bin2hex($packed);
            return implode('.', array_reverse(str_split($hex))) . '.ip6.arpa';
        }
        return null;
    }

    private static function lookupPtrViaDoh(string $arpa): ?string
    {
        $url = 'https://dns.google/resolve?name=' . rawurlencode($arpa) . '&type=PTR';
        $ctx = stream_context_create([
            'http' => [
                'method' => 'GET',
                'timeout' => 2.5,
                'header' => "Accept: application/dns-json\r\nUser-Agent: NeonMail/1.0\r\n",
                'ignore_errors' => true,
            ],
            'ssl' => [
                'verify_peer' => true,
                'verify_peer_name' => true,
            ],
        ]);
        $raw = @file_get_contents($url, false, $ctx);
        if (!is_string($raw) || $raw === '') {
            return null;
        }
        $data = json_decode($raw, true);
        if (!is_array($data) || empty($data['Answer']) || !is_array($data['Answer'])) {
            return null;
        }
        foreach ($data['Answer'] as $ans) {
            if ((int)($ans['type'] ?? 0) === 12 && !empty($ans['data']) && is_string($ans['data'])) {
                $candidate = rtrim(trim($ans['data']), '.');
                if ($candidate !== '' && preg_match('/^[a-zA-Z0-9.\-]+$/', $candidate)) {
                    return strtolower($candidate);
                }
            }
        }
        return null;
    }

    public static function resolvePtrForIp(string $ip): array
    {
        $arpa = self::ipToArpa($ip);
        if ($arpa !== null) {
            $records = @dns_get_record($arpa, DNS_PTR);
            if (is_array($records)) {
                foreach ($records as $rec) {
                    $target = rtrim(trim((string)($rec['target'] ?? '')), '.');
                    if ($target !== '' && $target !== $ip && preg_match('/^[a-zA-Z0-9.\-]+$/', $target)) {
                        return ['ptr' => strtolower($target), 'source' => 'ptr'];
                    }
                }
            }
        }

        $host = @gethostbyaddr($ip);
        if (is_string($host) && $host !== '' && $host !== $ip && preg_match('/^[a-zA-Z0-9.\-]+$/', $host)) {
            return ['ptr' => strtolower(rtrim($host, '.')), 'source' => 'ptr'];
        }

        // Fallback when container/local stub resolver does not answer PTR queries (public IPs only)
        if ($arpa !== null && self::isPublicIp($ip)) {
            $doh = self::lookupPtrViaDoh($arpa);
            if ($doh !== null && $doh !== $ip) {
                return ['ptr' => $doh, 'source' => 'ptr-doh'];
            }
        }

        return ['ptr' => null, 'source' => 'none'];
    }

    /**
     * Resolve default IMAP/SMTP host from the email domain's IP address -> reverse PTR record.
     */
    public static function resolveMailServerFromEmail(string $emailOrDomain): array
    {
        $input = trim($emailOrDomain);
        $domain = str_contains($input, '@')
            ? substr($input, (int)strrpos($input, '@') + 1)
            : $input;
        $domain = self::normalizeDomain($domain);

        $ip = null;
        $aRecords = @dns_get_record($domain, DNS_A);
        if (is_array($aRecords)) {
            foreach ($aRecords as $rec) {
                if (!empty($rec['ip']) && self::isAllowedIp((string)$rec['ip'])) {
                    $ip = (string)$rec['ip'];
                    break;
                }
            }
        }
        if ($ip === null) {
            $resolved = @gethostbyname($domain);
            if (is_string($resolved) && $resolved !== $domain && self::isAllowedIp($resolved)) {
                $ip = $resolved;
            }
        }
        if ($ip === null) {
            $aaaaRecords = @dns_get_record($domain, DNS_AAAA);
            if (is_array($aaaaRecords)) {
                foreach ($aaaaRecords as $rec) {
                    if (!empty($rec['ipv6']) && self::isAllowedIp((string)$rec['ipv6'])) {
                        $ip = (string)$rec['ipv6'];
                        break;
                    }
                }
            }
        }
        if ($ip === null) {
            // Fallback to MX host IP if apex domain has no A/AAAA record
            $mxRecords = @dns_get_record($domain, DNS_MX);
            if (is_array($mxRecords) && $mxRecords !== []) {
                usort($mxRecords, static fn(array $a, array $b): int => ((int)($a['pri'] ?? 99)) <=> ((int)($b['pri'] ?? 99)));
                foreach ($mxRecords as $mx) {
                    $mxHost = rtrim((string)($mx['target'] ?? ''), '.');
                    if ($mxHost !== '') {
                        $mxIp = @gethostbyname($mxHost);
                        if (is_string($mxIp) && $mxIp !== $mxHost && self::isAllowedIp($mxIp)) {
                            $ip = $mxIp;
                            break;
                        }
                    }
                }
            }
        }

        if ($ip === null) {
            if (self::isPrivateNetworkAllowed()) {
                $rawLocalHost = @gethostname();
                if (is_string($rawLocalHost) && trim($rawLocalHost) !== '') {
                    $localHost = strtolower(rtrim(trim($rawLocalHost), '.'));
                    $validLocal = false;
                    if (filter_var($localHost, FILTER_VALIDATE_IP) !== false) {
                        $validLocal = self::isAllowedIp($localHost);
                    } else {
                        try {
                            $localHost = self::normalizeDomain($localHost);
                            $validLocal = true;
                        } catch (InvalidArgumentException) {
                            $validLocal = false;
                        }
                    }
                    if ($validLocal) {
                        $localIp = filter_var($localHost, FILTER_VALIDATE_IP) !== false ? $localHost : null;
                        if ($localIp === null) {
                            $resolvedLocal = @gethostbyname($localHost);
                            if (is_string($resolvedLocal) && $resolvedLocal !== $localHost && self::isAllowedIp($resolvedLocal)) {
                                $localIp = $resolvedLocal;
                            }
                        }
                        return [
                            'domain' => $domain,
                            'ip' => $localIp,
                            'ptr' => null,
                            'host' => $localHost,
                            'source' => 'gethostname',
                        ];
                    }
                }
            }
            return [
                'domain' => $domain,
                'ip' => null,
                'ptr' => null,
                'host' => $domain,
                'source' => 'domain-fallback',
            ];
        }

        $ptrResult = self::resolvePtrForIp($ip);
        $ptrHost = $ptrResult['ptr'];

        // Verify PTR hostname itself looks valid and doesn't point to a blocked IP
        if ($ptrHost !== null) {
            $ptrIp = @gethostbyname($ptrHost);
            if (filter_var($ptrIp, FILTER_VALIDATE_IP) !== false && !self::isAllowedIp($ptrIp)) {
                $ptrHost = null;
            }
        }

        return [
            'domain' => $domain,
            'ip' => $ip,
            'ptr' => $ptrHost,
            'host' => $ptrHost ?? $domain,
            'source' => $ptrHost !== null ? $ptrResult['source'] : 'domain-fallback',
        ];
    }

    /**
     * Validate user-provided or resolved target host/port and return a pinned IP
     * to defend against SSRF and DNS rebinding attacks.
     */
    public static function validateAndPinTarget(string $host, int $port): array
    {
        $host = trim($host);
        if ($host === '' || strlen($host) > 253 || preg_match('/[\r\n\0\s\/@]/', $host)) {
            throw new InvalidArgumentException('サーバーホスト名が不正です。');
        }
        if ($port < 1 || $port > 65535 || in_array($port, self::BLOCKED_NON_MAIL_PORTS, true)) {
            throw new InvalidArgumentException("許可されていないポート番号です ({$port})。");
        }

        // If raw IP
        if (filter_var($host, FILTER_VALIDATE_IP) !== false) {
            if (!self::isAllowedIp($host)) {
                throw new InvalidArgumentException('プライベートIP・ローカルホストへの接続はセキュリティ上禁止されています。');
            }
            $connectIp = str_contains($host, ':') ? '[' . $host . ']' : $host;
            return ['host' => $host, 'ip' => $connectIp, 'port' => $port];
        }

        $normalized = self::normalizeDomain($host);
        $ips = [];

        $aRecords = @dns_get_record($normalized, DNS_A);
        if (is_array($aRecords)) {
            foreach ($aRecords as $rec) {
                if (!empty($rec['ip'])) {
                    $ips[] = (string)$rec['ip'];
                }
            }
        }
        if ($ips === []) {
            $fallbackIp = @gethostbyname($normalized);
            if (is_string($fallbackIp) && $fallbackIp !== $normalized) {
                $ips[] = $fallbackIp;
            }
        }
        if ($ips === []) {
            $aaaaRecords = @dns_get_record($normalized, DNS_AAAA);
            if (is_array($aaaaRecords)) {
                foreach ($aaaaRecords as $rec) {
                    if (!empty($rec['ipv6'])) {
                        $ips[] = (string)$rec['ipv6'];
                    }
                }
            }
        }

        if ($ips === []) {
            throw new RuntimeException("サーバー ({$normalized}) のIPアドレスを解決できませんでした。");
        }

        // Reject if ANY resolved address is not allowed (prevents dual-homed / rebinding tricks)
        foreach ($ips as $candidateIp) {
            if (!self::isAllowedIp($candidateIp)) {
                throw new InvalidArgumentException('内部ネットワークを指すホストには接続できません。');
            }
        }

        $pinnedIp = $ips[0];
        $connectIp = str_contains($pinnedIp, ':') ? '[' . $pinnedIp . ']' : $pinnedIp;
        return ['host' => $normalized, 'ip' => $connectIp, 'port' => $port];
    }
}

// ============================================================================
// 4. Zero-Mojibake Charset & MIME Engine (RFC 2045/2047/2231/3501/5322)
// ============================================================================
final class NmMime
{
    private const CHARSET_MAP = [
        'iso-2022-jp' => 'ISO-2022-JP-MS',
        'iso2022jp' => 'ISO-2022-JP-MS',
        'csiso2022jp' => 'ISO-2022-JP-MS',
        'iso-2022-jp-1' => 'ISO-2022-JP-MS',
        'iso-2022-jp-2' => 'ISO-2022-JP-MS',
        'iso-2022-jp-ms' => 'ISO-2022-JP-MS',
        'jis' => 'ISO-2022-JP-MS',
        'shift_jis' => 'CP932',
        'shift-jis' => 'CP932',
        'sjis' => 'CP932',
        'x-sjis' => 'CP932',
        'sjis-win' => 'CP932',
        'ms_kanji' => 'CP932',
        'windows-31j' => 'CP932',
        'cp932' => 'CP932',
        'csシフトjis' => 'CP932',
        'csshiftjis' => 'CP932',
        'euc-jp' => 'EUCJP-win',
        'eucjp' => 'EUCJP-win',
        'x-euc-jp' => 'EUCJP-win',
        'eucjp-win' => 'EUCJP-win',
        'euc-jp-ms' => 'EUCJP-win',
        'cseucpkdfmtjapanese' => 'EUCJP-win',
        'utf-8' => 'UTF-8',
        'utf8' => 'UTF-8',
        'unicode-1-1-utf-8' => 'UTF-8',
        'us-ascii' => 'Windows-1252',
        'ascii' => 'Windows-1252',
        'iso-8859-1' => 'Windows-1252',
        'iso_8859-1' => 'Windows-1252',
        'latin1' => 'Windows-1252',
        'latin-1' => 'Windows-1252',
        'cp1252' => 'Windows-1252',
        'windows-1252' => 'Windows-1252',
        'gb2312' => 'GB18030',
        'gb_2312-80' => 'GB18030',
        'gbk' => 'GB18030',
        'x-gbk' => 'GB18030',
        'gb18030' => 'GB18030',
        'big5' => 'BIG-5',
        'big5-hkscs' => 'BIG-5',
        'euc-kr' => 'EUC-KR',
        'ks_c_5601-1987' => 'EUC-KR',
        'cp949' => 'EUC-KR',
        'koi8-r' => 'KOI8-R',
        'windows-1251' => 'Windows-1251',
    ];

    /**
     * Pure-PHP RFC 3501 §5.1.3 Modified UTF-7 decoder for IMAP mailbox names.
     */
    public static function decodeModifiedUtf7(string $str): string
    {
        if (!str_contains($str, '&')) {
            return $str;
        }
        $out = '';
        $len = strlen($str);
        $i = 0;
        while ($i < $len) {
            if ($str[$i] !== '&') {
                $out .= $str[$i];
                $i++;
                continue;
            }
            $end = strpos($str, '-', $i + 1);
            if ($end === false) {
                $out .= substr($str, $i);
                break;
            }
            if ($end === $i + 1) {
                $out .= '&';
                $i = $end + 1;
                continue;
            }
            $encoded = substr($str, $i + 1, $end - $i - 1);
            $b64 = strtr($encoded, ',', '/');
            $pad = strlen($b64) % 4;
            if ($pad > 0) {
                $b64 .= str_repeat('=', 4 - $pad);
            }
            $utf16 = base64_decode($b64, true);
            if ($utf16 !== false && $utf16 !== '') {
                $utf8 = @mb_convert_encoding($utf16, 'UTF-8', 'UTF-16BE');
                $out .= is_string($utf8) ? $utf8 : $encoded;
            } else {
                $out .= '&' . $encoded . '-';
            }
            $i = $end + 1;
        }
        return $out;
    }

    /**
     * Pure-PHP RFC 3501 §5.1.3 Modified UTF-7 encoder for IMAP mailbox names.
     */
    public static function encodeModifiedUtf7(string $utf8): string
    {
        $out = '';
        $nonAscii = '';
        $flush = static function () use (&$out, &$nonAscii): void {
            if ($nonAscii === '') {
                return;
            }
            $utf16 = @mb_convert_encoding($nonAscii, 'UTF-16BE', 'UTF-8');
            $b64 = rtrim(strtr(base64_encode((string)$utf16), '/', ','), '=');
            $out .= '&' . $b64 . '-';
            $nonAscii = '';
        };

        $chars = preg_split('//u', $utf8, -1, PREG_SPLIT_NO_EMPTY);
        if (!is_array($chars)) {
            return $utf8;
        }
        foreach ($chars as $ch) {
            $ord = ord($ch);
            if (strlen($ch) === 1 && $ord >= 0x20 && $ord <= 0x7E) {
                $flush();
                $out .= ($ch === '&') ? '&-' : $ch;
            } else {
                $nonAscii .= $ch;
            }
        }
        $flush();
        return $out;
    }

    public static function normalizeCharset(?string $charset): string
    {
        if ($charset === null) {
            return '';
        }
        $cs = strtolower(trim($charset, " \t\r\n\"'"));
        // Strip RFC 2231 language tag (e.g. utf-8*ja -> utf-8)
        if (($star = strpos($cs, '*')) !== false) {
            $cs = substr($cs, 0, $star);
        }
        if ($cs === '') {
            return '';
        }
        return self::CHARSET_MAP[$cs] ?? strtoupper($cs);
    }

    public static function containsIso2022JpEscapes(string $bytes): bool
    {
        return str_contains($bytes, "\x1B\$B")
            || str_contains($bytes, "\x1B\$@")
            || str_contains($bytes, "\x1B(J")
            || str_contains($bytes, "\x1B(I")
            || str_contains($bytes, "\x1B\$(D");
    }

    public static function toUtf8(string $bytes, ?string $charset = null): string
    {
        if ($bytes === '') {
            return '';
        }

        $cs = self::normalizeCharset($charset);

        // Even if charset header is omitted or wrongly claims ASCII/UTF-8, detect ISO-2022-JP escapes
        if (self::containsIso2022JpEscapes($bytes)) {
            $cs = 'ISO-2022-JP-MS';
        }

        // Fast path: valid UTF-8 declared or pure ASCII without ISO-2022-JP escapes
        if ($cs === 'UTF-8' && mb_check_encoding($bytes, 'UTF-8')) {
            return $bytes;
        }
        if ($cs === '' && !preg_match('/[\x80-\xFF]/', $bytes)) {
            return $bytes;
        }

        // Try declared charset first (unless UTF-8 was misdeclared on non-UTF-8 bytes)
        if ($cs !== '' && $cs !== 'UTF-8') {
            $converted = self::convertEncodingSafe($bytes, $cs);
            if ($converted !== null) {
                return mb_scrub($converted, 'UTF-8');
            }
        }

        // Auto-detect Japanese & international encodings
        $detected = @mb_detect_encoding(
            $bytes,
            ['UTF-8', 'ISO-2022-JP-MS', 'CP932', 'EUCJP-win', 'Windows-1252', 'ISO-8859-1'],
            true
        );
        if (is_string($detected)) {
            if ($detected === 'UTF-8') {
                return mb_scrub($bytes, 'UTF-8');
            }
            $converted = self::convertEncodingSafe($bytes, $detected);
            if ($converted !== null) {
                return mb_scrub($converted, 'UTF-8');
            }
        }

        return mb_scrub($bytes, 'UTF-8');
    }

    private static function convertEncodingSafe(string $bytes, string $fromCharset): ?string
    {
        static $supported = null;
        if ($supported === null) {
            $supported = [];
            foreach (mb_list_encodings() as $enc) {
                $supported[strtoupper($enc)] = $enc;
            }
        }

        $upper = strtoupper($fromCharset);
        if (isset($supported[$upper])) {
            $res = @mb_convert_encoding($bytes, 'UTF-8', $supported[$upper]);
            if (is_string($res)) {
                return $res;
            }
        }

        if (function_exists('iconv')) {
            $res = @iconv($fromCharset, 'UTF-8//IGNORE', $bytes);
            if (is_string($res)) {
                return $res;
            }
        }

        return null;
    }

    /**
     * Full RFC 2047 MIME header decoder that merges consecutive encoded-words
     * of the same charset BEFORE converting to UTF-8 (fixes split multibyte sequences).
     */
    public static function decodeMimeHeader(string $raw): string
    {
        if ($raw === '') {
            return '';
        }
        // Unfold RFC 5322 folded headers
        $unfolded = preg_replace('/\r?\n[ \t]+/', ' ', $raw) ?? $raw;
        $unfolded = trim($unfolded);

        // RFC 2047 §6.2: linear whitespace between adjacent encoded-words is ignored
        $unfolded = preg_replace('/(\?=)[ \t]+(=\?)/', '$1$2', $unfolded) ?? $unfolded;

        $pattern = '/=\?([^?\s]+)\?([BQbq])\?([^?\s]*)\?=/';
        if (!preg_match($pattern, $unfolded)) {
            return self::toUtf8($unfolded);
        }

        $parts = preg_split($pattern, $unfolded, -1, PREG_SPLIT_DELIM_CAPTURE);
        if (!is_array($parts)) {
            return self::toUtf8($unfolded);
        }

        $out = '';
        $pendingCharset = null;
        $pendingBytes = '';

        $flushPending = static function () use (&$out, &$pendingCharset, &$pendingBytes): void {
            if ($pendingBytes !== '') {
                $out .= self::toUtf8($pendingBytes, $pendingCharset);
                $pendingBytes = '';
                $pendingCharset = null;
            }
        };

        $count = count($parts);
        for ($i = 0; $i < $count; $i += 4) {
            $literal = $parts[$i] ?? '';
            if ($literal !== '') {
                $flushPending();
                $out .= self::toUtf8($literal);
            }
            if ($i + 3 >= $count) {
                break;
            }
            $charset = self::normalizeCharset($parts[$i + 1]);
            $enc = strtoupper($parts[$i + 2]);
            $text = $parts[$i + 3];

            if ($enc === 'B') {
                $pad = strlen($text) % 4;
                if ($pad > 0) {
                    $text .= str_repeat('=', 4 - $pad);
                }
                $bytes = base64_decode($text, true);
                if ($bytes === false) {
                    $bytes = base64_decode($text, false) ?: '';
                }
            } else {
                // Q-encoding: underscore is space (0x20)
                $bytes = quoted_printable_decode(str_replace('_', ' ', $text));
            }

            if ($pendingCharset !== null && $pendingCharset === $charset) {
                $pendingBytes .= $bytes;
            } else {
                $flushPending();
                $pendingCharset = $charset;
                $pendingBytes = $bytes;
            }
        }
        $flushPending();

        return $out;
    }

    public static function encodeMimeHeader(string $text): string
    {
        $text = preg_replace('/[\r\n\0]+/', ' ', $text) ?? '';
        if ($text === '' || !preg_match('/[^\x20-\x7E]/', $text)) {
            return $text;
        }
        // Encode in UTF-8 Base64 chunks (RFC 2047 compliant, never splits multibyte codepoints)
        $chunks = [];
        $current = '';
        $chars = preg_split('//u', $text, -1, PREG_SPLIT_NO_EMPTY);
        if (!is_array($chars)) {
            return '=?UTF-8?B?' . base64_encode($text) . '?=';
        }
        foreach ($chars as $ch) {
            if (strlen($current . $ch) > 42) {
                $chunks[] = '=?UTF-8?B?' . base64_encode($current) . '?=';
                $current = $ch;
            } else {
                $current .= $ch;
            }
        }
        if ($current !== '') {
            $chunks[] = '=?UTF-8?B?' . base64_encode($current) . '?=';
        }
        return implode("\r\n ", $chunks);
    }

    public static function decodeTransferEncoding(string $data, ?string $encoding): string
    {
        $enc = strtolower(trim((string)$encoding));
        if ($enc === 'base64') {
            $clean = preg_replace('/[^A-Za-z0-9+\/=]/', '', $data) ?? $data;
            $decoded = base64_decode($clean, false);
            return is_string($decoded) ? $decoded : $data;
        }
        if ($enc === 'quoted-printable') {
            return quoted_printable_decode($data);
        }
        return $data;
    }

    public static function parseHeaderBlock(string $headerBlock): array
    {
        $headers = [];
        $lines = preg_split('/\r?\n/', $headerBlock) ?: [];
        $currentKey = null;
        $currentVal = '';

        foreach ($lines as $line) {
            if ($line === '') {
                continue;
            }
            if (($line[0] === ' ' || $line[0] === "\t") && $currentKey !== null) {
                $currentVal .= "\r\n" . $line;
            } elseif (($colon = strpos($line, ':')) !== false) {
                if ($currentKey !== null) {
                    $headers[$currentKey][] = trim($currentVal);
                }
                $currentKey = strtolower(trim(substr($line, 0, $colon)));
                $currentVal = ltrim(substr($line, $colon + 1));
            }
        }
        if ($currentKey !== null) {
            $headers[$currentKey][] = trim($currentVal);
        }
        return $headers;
    }

    public static function firstHeader(array $headers, string $name): string
    {
        $key = strtolower($name);
        return isset($headers[$key][0]) ? (string)$headers[$key][0] : '';
    }

    /**
     * Parse Content-Type / Content-Disposition header parameters including RFC 2231 continuations.
     */
    public static function parseHeaderParams(string $header): array
    {
        $unfolded = preg_replace('/\r?\n[ \t]+/', ' ', $header) ?? $header;
        $parts = self::splitOutsideQuotes($unfolded, ';');
        $main = strtolower(trim(array_shift($parts) ?? ''));
        $params = [];
        $continuations = [];

        foreach ($parts as $part) {
            $part = trim($part);
            if ($part === '' || !str_contains($part, '=')) {
                continue;
            }
            [$k, $v] = explode('=', $part, 2);
            $k = strtolower(trim($k));
            $v = trim($v);
            if (strlen($v) >= 2 && $v[0] === '"' && $v[strlen($v) - 1] === '"') {
                $v = stripcslashes(substr($v, 1, -1));
            }
            if (preg_match('/^([a-z0-9_\-]+)\*(\d+)(\*?)$/', $k, $m)) {
                $base = $m[1];
                $idx = (int)$m[2];
                $isExt = ($m[3] === '*');
                $continuations[$base][$idx] = ['val' => $v, 'ext' => $isExt];
            } elseif (str_ends_with($k, '*')) {
                $base = substr($k, 0, -1);
                $params[$base] = self::decodeRfc2231Value($v);
            } else {
                if (!isset($params[$k])) {
                    $params[$k] = self::decodeMimeHeader($v);
                }
            }
        }

        foreach ($continuations as $base => $segments) {
            ksort($segments);
            $combined = '';
            $charset = null;
            foreach ($segments as $idx => $seg) {
                $val = $seg['val'];
                if ($idx === 0 && $seg['ext'] && preg_match("/^([^']*)'[^']*'(.*)$/", $val, $m)) {
                    $charset = $m[1];
                    $combined .= rawurldecode($m[2]);
                } elseif ($seg['ext']) {
                    $combined .= rawurldecode($val);
                } else {
                    $combined .= $val;
                }
            }
            $params[$base] = $charset !== null ? self::toUtf8($combined, $charset) : self::decodeMimeHeader($combined);
        }

        return ['value' => $main, 'params' => $params];
    }

    private static function decodeRfc2231Value(string $val): string
    {
        if (preg_match("/^([^']*)'[^']*'(.*)$/", $val, $m)) {
            return self::toUtf8(rawurldecode($m[2]), $m[1]);
        }
        return self::decodeMimeHeader(rawurldecode($val));
    }

    private static function splitOutsideQuotes(string $str, string $delimiter): array
    {
        $result = [];
        $buf = '';
        $inQuote = false;
        $escape = false;
        $len = strlen($str);
        for ($i = 0; $i < $len; $i++) {
            $ch = $str[$i];
            if ($escape) {
                $buf .= $ch;
                $escape = false;
                continue;
            }
            if ($ch === '\\' && $inQuote) {
                $buf .= $ch;
                $escape = true;
                continue;
            }
            if ($ch === '"') {
                $inQuote = !$inQuote;
                $buf .= $ch;
                continue;
            }
            if ($ch === $delimiter && !$inQuote) {
                $result[] = $buf;
                $buf = '';
                continue;
            }
            $buf .= $ch;
        }
        if ($buf !== '') {
            $result[] = $buf;
        }
        return $result;
    }

    public static function parseAddressList(string $raw): array
    {
        if (trim($raw) === '') {
            return [];
        }
        $unfolded = preg_replace('/\r?\n[ \t]+/', ' ', $raw) ?? $raw;
        $items = self::splitOutsideQuotes($unfolded, ',');
        $out = [];
        foreach ($items as $item) {
            $item = trim($item);
            if ($item === '') {
                continue;
            }
            if (preg_match('/^(.*)<([^<>]+)>\s*$/', $item, $m)) {
                $name = trim(self::decodeMimeHeader(trim($m[1])), " \t\"'");
                $email = trim($m[2]);
            } elseif (preg_match('/([A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,})/', $item, $m)) {
                $email = trim($m[1]);
                $name = trim(self::decodeMimeHeader(str_replace($email, '', $item)), " \t\"'()");
            } else {
                $name = self::decodeMimeHeader($item);
                $email = '';
            }
            $out[] = [
                'name' => $name !== '' ? $name : $email,
                'email' => $email,
            ];
        }
        return $out;
    }

    public static function parseDateToTimestamp(string $dateStr): int
    {
        if (trim($dateStr) === '') {
            return 0;
        }
        // Strip trailing parenthesized timezone comments like "(JST)" that older strtotime parsers dislike
        $cleaned = preg_replace('/\s*\([^)]*\)\s*$/', '', trim($dateStr)) ?? trim($dateStr);
        $ts = @strtotime($cleaned);
        return is_int($ts) && $ts > 0 ? $ts : 0;
    }

    /**
     * Parse full raw RFC 5322 email into text, sanitized html, cidMap, and attachments.
     */
    public static function parseRawMessage(string $raw, ?int $extractAttachmentIndex = null): array
    {
        [$headerBlock, $body] = self::splitHeaderAndBody($raw);
        $headers = self::parseHeaderBlock($headerBlock);

        $state = [
            'textParts' => [],
            'htmlParts' => [],
            'cidMap' => [],
            'attachments' => [],
            'extractedAttachment' => null,
            'targetAttachmentIndex' => $extractAttachmentIndex,
        ];

        self::walkMimePart($headers, $body, $state, 0);

        $textBody = trim(implode("\n\n", $state['textParts']));
        $rawHtml = implode("\n", $state['htmlParts']);
        $sanitized = ['html' => '', 'hasRemoteImages' => false];
        if ($rawHtml !== '') {
            $sanitized = self::sanitizeHtml($rawHtml, $state['cidMap']);
        }

        // If only HTML exists, synthesize plain-text fallback
        if ($textBody === '' && $sanitized['html'] !== '') {
            $plain = html_entity_decode(strip_tags(preg_replace('/<(br|p|div|li|tr)[^>]*>/i', "\n", $sanitized['html']) ?? $sanitized['html']), ENT_QUOTES | ENT_HTML5, 'UTF-8');
            $textBody = trim(preg_replace("/\n{3,}/", "\n\n", $plain) ?? $plain);
        }

        $dateRaw = self::firstHeader($headers, 'date');
        return [
            'subject' => self::decodeMimeHeader(self::firstHeader($headers, 'subject')) ?: '(件名なし)',
            'from' => self::parseAddressList(self::firstHeader($headers, 'from')),
            'to' => self::parseAddressList(self::firstHeader($headers, 'to')),
            'cc' => self::parseAddressList(self::firstHeader($headers, 'cc')),
            'replyTo' => self::parseAddressList(self::firstHeader($headers, 'reply-to')),
            'date' => $dateRaw,
            'timestamp' => self::parseDateToTimestamp($dateRaw),
            'messageId' => trim(self::firstHeader($headers, 'message-id')),
            'inReplyTo' => trim(self::firstHeader($headers, 'in-reply-to')),
            'references' => trim(self::firstHeader($headers, 'references')),
            'text' => $textBody,
            'html' => $sanitized['html'],
            'hasRemoteImages' => $sanitized['hasRemoteImages'],
            'attachments' => $state['attachments'],
            'extractedAttachment' => $state['extractedAttachment'],
            'rawHeaders' => self::toUtf8($headerBlock),
        ];
    }

    private static function splitHeaderAndBody(string $raw): array
    {
        if (preg_match("/\r?\n\r?\n/", $raw, $m, PREG_OFFSET_CAPTURE)) {
            $pos = (int)$m[0][1];
            $sepLen = strlen($m[0][0]);
            return [substr($raw, 0, $pos), substr($raw, $pos + $sepLen)];
        }
        return [$raw, ''];
    }

    private static function walkMimePart(array $headers, string $body, array &$state, int $depth): void
    {
        if ($depth > 12) {
            return;
        }
        $ctHeader = self::firstHeader($headers, 'content-type') ?: 'text/plain; charset=us-ascii';
        $ct = self::parseHeaderParams($ctHeader);
        $mimeType = $ct['value'] ?: 'text/plain';
        $ctParams = $ct['params'];

        $cdHeader = self::firstHeader($headers, 'content-disposition');
        $cd = $cdHeader !== '' ? self::parseHeaderParams($cdHeader) : ['value' => '', 'params' => []];
        $disposition = $cd['value'];

        $cte = self::firstHeader($headers, 'content-transfer-encoding');
        $contentId = trim(self::firstHeader($headers, 'content-id'), " \t<>");

        // Multipart recursion
        if (str_starts_with($mimeType, 'multipart/') && !empty($ctParams['boundary'])) {
            $boundary = $ctParams['boundary'];
            $delim = '--' . $boundary;
            $chunks = explode($delim, $body);
            // Skip preamble ($chunks[0])
            $chunkCount = count($chunks);
            for ($i = 1; $i < $chunkCount; $i++) {
                $chunk = $chunks[$i];
                if (str_starts_with(ltrim($chunk), '--')) {
                    break; // Closing boundary
                }
                $chunk = preg_replace('/^\r?\n/', '', $chunk) ?? $chunk;
                $chunk = preg_replace('/\r?\n$/', '', $chunk) ?? $chunk;
                [$subHdrRaw, $subBody] = self::splitHeaderAndBody($chunk);
                $subHeaders = self::parseHeaderBlock($subHdrRaw);
                self::walkMimePart($subHeaders, $subBody, $state, $depth + 1);
            }
            return;
        }

        // Embedded RFC822 message
        if ($mimeType === 'message/rfc822') {
            $decoded = self::decodeTransferEncoding($body, $cte);
            [$subHdrRaw, $subBody] = self::splitHeaderAndBody($decoded);
            $subHeaders = self::parseHeaderBlock($subHdrRaw);
            self::walkMimePart($subHeaders, $subBody, $state, $depth + 1);
            return;
        }

        $decodedBytes = self::decodeTransferEncoding($body, $cte);
        $filename = $cd['params']['filename'] ?? $ctParams['name'] ?? '';

        $isAttachment = ($disposition === 'attachment')
            || ($filename !== '' && $disposition !== 'inline' && !in_array($mimeType, ['text/plain', 'text/html'], true))
            || (!in_array($mimeType, ['text/plain', 'text/html'], true) && $contentId === '');

        // Inline CID image
        if ($contentId !== '' && str_starts_with($mimeType, 'image/')) {
            $safeInlineMimes = ['image/png', 'image/jpeg', 'image/jpg', 'image/gif', 'image/webp'];
            if (in_array($mimeType, $safeInlineMimes, true) && strlen($decodedBytes) <= 5242880) {
                $state['cidMap'][strtolower($contentId)] = 'data:' . $mimeType . ';base64,' . base64_encode($decodedBytes);
            }
            if ($disposition !== 'attachment') {
                return;
            }
        }

        if ($isAttachment) {
            $idx = count($state['attachments']);
            $safeName = $filename !== '' ? basename(str_replace(["\0", '\\', '/'], '_', $filename)) : ('attachment_' . ($idx + 1));
            $meta = [
                'index' => $idx,
                'filename' => $safeName,
                'mime' => $mimeType,
                'size' => strlen($decodedBytes),
                'contentId' => $contentId,
            ];
            $state['attachments'][] = $meta;
            if ($state['targetAttachmentIndex'] !== null && $state['targetAttachmentIndex'] === $idx) {
                $state['extractedAttachment'] = $meta + ['data' => $decodedBytes];
            }
            return;
        }

        $charset = $ctParams['charset'] ?? null;
        if ($mimeType === 'text/html' && ($charset === null || $charset === '')) {
            // Sniff <meta charset="..."> inside HTML if MIME header omitted charset
            if (preg_match('/<meta[^>]+charset=["\']?\s*([a-zA-Z0-9_\-]+)/i', $decodedBytes, $m)) {
                $charset = $m[1];
            }
        }

        $utf8 = self::toUtf8($decodedBytes, $charset);
        $utf8 = str_replace(["\r\n", "\r"], "\n", $utf8);

        if ($mimeType === 'text/plain') {
            // Handle RFC 3676 format=flowed; delsp=yes cleanly
            if (strtolower((string)($ctParams['format'] ?? '')) === 'flowed') {
                $delsp = strtolower((string)($ctParams['delsp'] ?? '')) === 'yes';
                $utf8 = self::unflowText($utf8, $delsp);
            }
            $state['textParts'][] = $utf8;
        } elseif ($mimeType === 'text/html') {
            $state['htmlParts'][] = $utf8;
        }
    }

    private static function unflowText(string $text, bool $delsp): string
    {
        $lines = explode("\n", $text);
        $out = [];
        $buf = '';
        foreach ($lines as $line) {
            // Signature separator "-- " must not be flowed
            if ($line === '-- ') {
                if ($buf !== '') {
                    $out[] = $buf;
                    $buf = '';
                }
                $out[] = $line;
                continue;
            }
            if (str_starts_with($line, ' ')) {
                $line = substr($line, 1); // space-stuffing removal
            }
            if (!str_starts_with($line, '>') && str_ends_with($line, ' ')) {
                $buf .= $delsp ? substr($line, 0, -1) : $line;
            } else {
                $out[] = $buf . $line;
                $buf = '';
            }
        }
        if ($buf !== '') {
            $out[] = $buf;
        }
        return implode("\n", $out);
    }

    /**
     * Strict server-side HTML sanitizer for email bodies (defense in depth with sandboxed iframe).
     */
    public static function sanitizeHtml(string $html, array $cidMap = []): array
    {
        $hasRemoteImages = false;
        if (!class_exists('DOMDocument')) {
            return ['html' => nl2br(htmlspecialchars(strip_tags($html), ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8')), 'hasRemoteImages' => false];
        }

        $dom = new DOMDocument('1.0', 'UTF-8');
        $prevErrors = libxml_use_internal_errors(true);
        // Ensure DOMDocument treats input strictly as UTF-8
        $wrapped = '<!DOCTYPE html><html><head><meta charset="UTF-8"></head><body>' . $html . '</body></html>';
        @$dom->loadHTML('<?xml encoding="UTF-8"?>' . $wrapped, LIBXML_NOERROR | LIBXML_NOWARNING | LIBXML_NONET);
        libxml_clear_errors();
        libxml_use_internal_errors($prevErrors);

        // Remove XML encoding processing instruction added above
        foreach (iterator_to_array($dom->childNodes) as $child) {
            if ($child->nodeType === XML_PI_NODE) {
                $dom->removeChild($child);
            }
        }

        $blockedTags = [
            'script', 'iframe', 'frame', 'frameset', 'object', 'embed', 'applet',
            'form', 'input', 'button', 'textarea', 'select', 'option', 'meta',
            'base', 'link', 'title', 'audio', 'video', 'source', 'track',
            'canvas', 'template', 'svg', 'math', 'portal', 'dialog',
        ];

        foreach ($blockedTags as $tag) {
            $nodes = $dom->getElementsByTagName($tag);
            for ($i = $nodes->length - 1; $i >= 0; $i--) {
                $n = $nodes->item($i);
                if ($n !== null && $n->parentNode !== null) {
                    $n->parentNode->removeChild($n);
                }
            }
        }

        // Sanitize <style> elements (strip @import, CSS escapes, external url()/image-set(), and closing tag tricks)
        $styles = $dom->getElementsByTagName('style');
        for ($i = $styles->length - 1; $i >= 0; $i--) {
            $st = $styles->item($i);
            if ($st === null) {
                continue;
            }
            $css = str_replace('\\', '', $st->textContent);
            $css = preg_replace('/<\/?style[^>]*>/i', '', $css) ?? $css;
            $css = preg_replace('/@import\b[^;]*;?/i', '', $css) ?? $css;
            $css = preg_replace('/expression\s*\(/i', 'blocked(', $css) ?? $css;
            $css = preg_replace('/(?:url|image-set)\s*\([^)]*\)/i', 'none', $css) ?? $css;
            $css = preg_replace('/https?:\/\/[^\s\'"\)]+/i', '', $css) ?? $css;
            $st->textContent = $css;
        }

        $xpath = new DOMXPath($dom);
        $all = $xpath->query('//*');
        if ($all !== false) {
            foreach ($all as $el) {
                if (!$el instanceof DOMElement) {
                    continue;
                }
                $tagName = strtolower($el->tagName);
                $removeAttrs = [];
                foreach (iterator_to_array($el->attributes) as $attr) {
                    $attrName = strtolower($attr->name);
                    $attrVal = trim($attr->value);

                    // Strip all event handlers and dangerous attributes
                    if (str_starts_with($attrName, 'on') || in_array($attrName, ['srcdoc', 'formaction', 'xlink:href', 'ping', 'srcset', 'background', 'poster'], true)) {
                        $removeAttrs[] = $attr->name;
                        continue;
                    }

                    if ($attrName === 'style') {
                        $cleanStyle = str_replace('\\', '', $attrVal);
                        $cleanStyle = preg_replace('/expression\s*\(/i', '', $cleanStyle) ?? $cleanStyle;
                        $cleanStyle = preg_replace('/(?:url|image-set)\s*\([^)]*\)/i', 'none', $cleanStyle) ?? $cleanStyle;
                        $cleanStyle = preg_replace('/https?:\/\/[^\s\'"\)]+/i', '', $cleanStyle) ?? $cleanStyle;
                        $cleanStyle = preg_replace('/position\s*:\s*fixed/i', 'position:relative', $cleanStyle) ?? $cleanStyle;
                        $el->setAttribute('style', $cleanStyle);
                        continue;
                    }

                    if ($attrName === 'href') {
                        $lower = strtolower(preg_replace('/[\x00-\x20]+/', '', $attrVal) ?? '');
                        if (preg_match('/^(https?:|mailto:|#)/i', $lower)) {
                            $el->setAttribute('target', '_blank');
                            $el->setAttribute('rel', 'noopener noreferrer');
                        } else {
                            $removeAttrs[] = $attr->name;
                        }
                        continue;
                    }

                    if ($attrName === 'src' && $tagName === 'img') {
                        $lower = strtolower(preg_replace('/[\x00-\x20]+/', '', $attrVal) ?? '');
                        if (str_starts_with($lower, 'cid:')) {
                            $cidKey = strtolower(trim(substr($attrVal, 4), "<> \t"));
                            if (isset($cidMap[$cidKey])) {
                                $el->setAttribute('src', $cidMap[$cidKey]);
                            } else {
                                $removeAttrs[] = $attr->name;
                            }
                        } elseif (preg_match('/^https?:\/\//i', $attrVal)) {
                            $hasRemoteImages = true;
                            $el->setAttribute('data-remote-src', $attrVal);
                            $el->setAttribute('src', 'data:image/gif;base64,R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7');
                            $el->setAttribute('loading', 'lazy');
                            $el->setAttribute('referrerpolicy', 'no-referrer');
                        } elseif (preg_match('/^data:image\/(png|jpeg|jpg|gif|webp);base64,/i', $attrVal)) {
                            // Allowed safe inline raster image
                        } else {
                            $removeAttrs[] = $attr->name;
                        }
                    } elseif ($attrName === 'src') {
                        $removeAttrs[] = $attr->name;
                    }
                }
                foreach ($removeAttrs as $a) {
                    $el->removeAttribute($a);
                }
            }
        }

        // Automatically turn bare http(s) URLs in non-link HTML text nodes into safe clickable links
        self::linkifyDomTextNodes($dom, $xpath);

        // Preserve sanitized <head> <style> elements + <body> inner HTML without duplicating body styles
        $styleHtml = '';
        $headNode = $dom->getElementsByTagName('head')->item(0);
        if ($headNode !== null) {
            foreach ($headNode->getElementsByTagName('style') as $st) {
                $styleHtml .= $dom->saveHTML($st);
            }
        }
        $bodyNode = $dom->getElementsByTagName('body')->item(0);
        $bodyHtml = '';
        if ($bodyNode !== null) {
            foreach ($bodyNode->childNodes as $child) {
                $bodyHtml .= $dom->saveHTML($child);
            }
        }

        return [
            'html' => $styleHtml . $bodyHtml,
            'hasRemoteImages' => $hasRemoteImages,
        ];
    }

    private static function linkifyDomTextNodes(DOMDocument $dom, DOMXPath $xpath): void
    {
        $textNodes = $xpath->query('//body//text()[not(ancestor::a) and not(ancestor::style) and not(ancestor::script)]');
        if ($textNodes === false) {
            return;
        }
        $pattern = '/https?:\/\/[^\s<>"\'\x{3000}-\x{9FFF}\x{FF00}-\x{FFEF}]+/u';
        foreach (iterator_to_array($textNodes) as $node) {
            if (!$node instanceof DOMText || $node->parentNode === null) {
                continue;
            }
            $val = $node->nodeValue;
            if ($val === null || !str_contains($val, 'http')) {
                continue;
            }
            if (!preg_match_all($pattern, $val, $matches, PREG_OFFSET_CAPTURE)) {
                continue;
            }
            $frag = $dom->createDocumentFragment();
            $cursor = 0;
            foreach ($matches[0] as [$rawUrl, $offset]) {
                if ($offset > $cursor) {
                    $frag->appendChild($dom->createTextNode(substr($val, $cursor, $offset - $cursor)));
                }
                [$cleanUrl, $trail] = self::trimTrailingUrlPunctuation($rawUrl);
                if (filter_var($cleanUrl, FILTER_VALIDATE_URL) !== false && preg_match('/^https?:\/\//i', $cleanUrl)) {
                    $a = $dom->createElement('a');
                    $a->setAttribute('href', $cleanUrl);
                    $a->setAttribute('target', '_blank');
                    $a->setAttribute('rel', 'noopener noreferrer');
                    $a->appendChild($dom->createTextNode($cleanUrl));
                    $frag->appendChild($a);
                } else {
                    $frag->appendChild($dom->createTextNode($cleanUrl));
                }
                if ($trail !== '') {
                    $frag->appendChild($dom->createTextNode($trail));
                }
                $cursor = $offset + strlen($rawUrl);
            }
            if ($cursor < strlen($val)) {
                $frag->appendChild($dom->createTextNode(substr($val, $cursor)));
            }
            $node->parentNode->replaceChild($frag, $node);
        }
    }

    private static function trimTrailingUrlPunctuation(string $url): array
    {
        $trail = '';
        while ($url !== '') {
            $last = mb_substr($url, -1, 1, 'UTF-8');
            if ($last === ')') {
                if (substr_count($url, ')') > substr_count($url, '(')) {
                    $url = substr($url, 0, -1);
                    $trail = ')' . $trail;
                    continue;
                }
                break;
            }
            if (in_array($last, ['.', ',', ';', ':', '!', '?', '>', ']', '}', "'", '"', '。', '、', '」', '』', '）', '】', '〉', '》', '〕', '・'], true)) {
                $url = mb_substr($url, 0, -1, 'UTF-8');
                $trail = $last . $trail;
                continue;
            }
            break;
        }
        return [$url, $trail];
    }
}

// ============================================================================
// 5. Pure-PHP IMAP4rev1 Client (Literal-aware, RFC 3501, PHP 8.1-8.5)
// ============================================================================
final class NmImapClient
{
    /** @var resource|null */
    private $fp = null;
    private int $tagCounter = 0;
    /** @var array<string, bool> */
    private array $capabilities = [];
    private string $namespacePrefix = '';
    private string $delimiter = '.';
    private ?string $selectedFolder = null;

    public function __destruct()
    {
        $this->disconnect();
    }

    public function connect(string $host, int $port, string $encryption = 'ssl', bool $verifyPeer = true, int $timeout = 12): void
    {
        $pinned = NmDnsResolver::validateAndPinTarget($host, $port);
        $scheme = ($encryption === 'ssl') ? 'ssl' : 'tcp';
        $ctx = stream_context_create([
            'ssl' => [
                'verify_peer' => $verifyPeer,
                'verify_peer_name' => $verifyPeer,
                'allow_self_signed' => !$verifyPeer,
                'peer_name' => $pinned['host'],
                'SNI_enabled' => true,
            ],
        ]);

        $errno = 0;
        $errstr = '';
        $fp = @stream_socket_client(
            "{$scheme}://{$pinned['ip']}:{$pinned['port']}",
            $errno,
            $errstr,
            $timeout,
            STREAM_CLIENT_CONNECT,
            $ctx
        );
        if (!is_resource($fp)) {
            throw new RuntimeException("IMAPサーバー ({$pinned['host']}:{$port}) へ接続できませんでした: {$errstr}", 502);
        }
        stream_set_timeout($fp, $timeout);
        $this->fp = $fp;

        $greeting = $this->readLine();
        if (!str_starts_with($greeting, '* OK') && !str_starts_with($greeting, '* PREAUTH')) {
            throw new RuntimeException('IMAPサーバーから有効な応答がありませんでした。', 502);
        }
        $this->parseCapabilitiesFromText($greeting);

        if ($encryption === 'starttls') {
            $resp = $this->command('STARTTLS');
            if (!$resp['ok']) {
                throw new RuntimeException('IMAP STARTTLS の開始に失敗しました。', 502);
            }
            $crypto = @stream_socket_enable_crypto($this->fp, true, STREAM_CRYPTO_METHOD_TLSv1_2_CLIENT | STREAM_CRYPTO_METHOD_TLSv1_3_CLIENT);
            if ($crypto !== true) {
                throw new RuntimeException('IMAP STARTTLS 暗号化ハンドシェイクに失敗しました。', 502);
            }
            $this->capabilities = [];
        }

        if ($this->capabilities === []) {
            $capResp = $this->command('CAPABILITY');
            foreach ($capResp['lines'] as $l) {
                $this->parseCapabilitiesFromText($l);
            }
        }
    }

    public function login(string $user, string $password): void
    {
        // Use IMAP literals so passwords with quotes, backslashes, or spaces never break or inject commands
        $resp = $this->commandWithLiterals('LOGIN', [$user, $password]);
        if (!$resp['ok']) {
            throw new RuntimeException('認証に失敗しました。メールアドレスまたはパスワードを確認してください。', 401);
        }
        // Refresh capabilities post-login
        $capResp = $this->command('CAPABILITY');
        foreach ($capResp['lines'] as $l) {
            $this->parseCapabilitiesFromText($l);
        }
        $this->detectNamespace();
    }

    public function disconnect(): void
    {
        if (is_resource($this->fp)) {
            @fwrite($this->fp, "ZZ99 LOGOUT\r\n");
            @fclose($this->fp);
            $this->fp = null;
        }
    }

    public function hasCapability(string $cap): bool
    {
        return isset($this->capabilities[strtoupper($cap)]);
    }

    public function getNamespacePrefix(): string
    {
        return $this->namespacePrefix;
    }

    public function getDelimiter(): string
    {
        return $this->delimiter;
    }

    private function detectNamespace(): void
    {
        if (!$this->hasCapability('NAMESPACE')) {
            return;
        }
        $resp = $this->command('NAMESPACE');
        if (!$resp['ok']) {
            return;
        }
        foreach ($resp['lines'] as $line) {
            if (preg_match('/^\*\s+NAMESPACE\s+\(\("([^"]*)"\s+"([^"]*)"\)/i', $line, $m)) {
                $this->namespacePrefix = $m[1];
                $this->delimiter = $m[2] !== '' ? $m[2] : '.';
                return;
            }
        }
    }

    private function parseCapabilitiesFromText(string $text): void
    {
        if (preg_match('/\[CAPABILITY\s+([^\]]+)\]/i', $text, $m)) {
            foreach (preg_split('/\s+/', trim($m[1])) ?: [] as $cap) {
                $this->capabilities[strtoupper($cap)] = true;
            }
        } elseif (preg_match('/^\*\s+CAPABILITY\s+(.+)$/i', $text, $m)) {
            foreach (preg_split('/\s+/', trim($m[1])) ?: [] as $cap) {
                $this->capabilities[strtoupper($cap)] = true;
            }
        }
    }

    private function nextTag(): string
    {
        $this->tagCounter++;
        return 'A' . $this->tagCounter;
    }

    private function quoteMailbox(string $mailbox): string
    {
        if (preg_match('/[\r\n\0]/', $mailbox)) {
            throw new InvalidArgumentException('フォルダ名に不正な文字が含まれています。');
        }
        return '"' . str_replace(['\\', '"'], ['\\\\', '\\"'], $mailbox) . '"';
    }

    private function readLine(): string
    {
        if (!is_resource($this->fp)) {
            throw new RuntimeException('IMAP接続が切断されました。', 502);
        }
        $line = fgets($this->fp);
        if ($line === false) {
            $meta = stream_get_meta_data($this->fp);
            if (!empty($meta['timed_out'])) {
                throw new RuntimeException('IMAPサーバーの応答がタイムアウトしました。', 504);
            }
            throw new RuntimeException('IMAPサーバーから応答を読み取れませんでした。', 502);
        }
        return rtrim($line, "\r\n");
    }

    private function readExactBytes(int $length): string
    {
        if (!is_resource($this->fp)) {
            throw new RuntimeException('IMAP接続が切断されました。', 502);
        }
        $buf = '';
        $remaining = $length;
        while ($remaining > 0) {
            $chunk = fread($this->fp, min($remaining, 65536));
            if ($chunk === false || $chunk === '') {
                $meta = stream_get_meta_data($this->fp);
                if (!empty($meta['timed_out'])) {
                    throw new RuntimeException('IMAPデータの受信がタイムアウトしました。', 504);
                }
                break;
            }
            $buf .= $chunk;
            $remaining -= strlen($chunk);
        }
        return $buf;
    }

    /**
     * Send an IMAP command and read all untagged responses including binary literals {N}.
     */
    private function command(string $cmd): array
    {
        if (!is_resource($this->fp)) {
            throw new RuntimeException('IMAP未接続です。', 502);
        }
        $tag = $this->nextTag();
        $written = @fwrite($this->fp, "{$tag} {$cmd}\r\n");
        if ($written === false) {
            throw new RuntimeException('IMAPコマンドの送信に失敗しました。', 502);
        }
        return $this->readTaggedResponse($tag);
    }

    private function waitForContinuation(string $tag): array
    {
        for ($attempts = 0; $attempts < 200; $attempts++) {
            $line = $this->readLine();
            if (str_starts_with($line, '+')) {
                return ['ok' => true, 'line' => $line];
            }
            if (str_starts_with($line, $tag . ' ')) {
                return ['ok' => false, 'line' => $line];
            }
            // Ignore untagged server notices (* OK / * N EXISTS) arriving before +
        }
        return ['ok' => false, 'line' => 'Unexpected IMAP continuation response'];
    }

    /**
     * Send an IMAP command with synchronizing string literals (for credentials/search/append).
     */
    private function commandWithLiterals(string $verb, array $args): array
    {
        if (!is_resource($this->fp)) {
            throw new RuntimeException('IMAP未接続です。', 502);
        }
        $tag = $this->nextTag();
        $first = true;
        foreach ($args as $i => $arg) {
            $len = strlen($arg);
            $prefix = $first ? "{$tag} {$verb} " : ' ';
            $first = false;
            @fwrite($this->fp, "{$prefix}{{$len}}\r\n");
            $cont = $this->waitForContinuation($tag);
            if (!$cont['ok']) {
                return ['ok' => false, 'status' => $cont['line'], 'lines' => [], 'literals' => []];
            }
            $suffix = ($i === count($args) - 1) ? "\r\n" : '';
            @fwrite($this->fp, $arg . $suffix);
        }
        return $this->readTaggedResponse($tag);
    }

    private function readTaggedResponse(string $tag): array
    {
        $lines = [];
        $literals = [];
        $ok = false;
        $statusLine = '';
        $maxLiteralBytes = 52428800; // 50 MB safety cap
        $totalLiteralBytes = 0;
        $lineCount = 0;

        while (true) {
            $line = $this->readLine();
            $lineCount++;
            if ($lineCount > 50000) {
                throw new RuntimeException('IMAPレスポンスが上限を超えました。', 502);
            }
            if (str_starts_with($line, $tag . ' ')) {
                $statusLine = $line;
                $ok = str_starts_with(substr($line, strlen($tag) + 1), 'OK');
                break;
            }
            // Literal handling: line ends with {1234}
            if (preg_match('/\{(\d+)\}$/', $line, $m)) {
                $litLen = (int)$m[1];
                $totalLiteralBytes += $litLen;
                if ($litLen > $maxLiteralBytes || $totalLiteralBytes > $maxLiteralBytes) {
                    throw new RuntimeException('メールデータサイズが上限（50MB）を超えています。', 413);
                }
                $litData = $this->readExactBytes($litLen);
                $litIdx = count($literals);
                $literals[$litIdx] = $litData;
                // Read remainder of the IMAP response line after the literal
                $tail = $this->readLine();
                // Keep accumulating if another literal appears on the same FETCH item
                $combined = $line . '<<LIT:' . $litIdx . '>>' . $tail;
                while (preg_match('/\{(\d+)\}$/', $tail, $m2)) {
                    $litLen2 = (int)$m2[1];
                    $totalLiteralBytes += $litLen2;
                    if ($litLen2 > $maxLiteralBytes || $totalLiteralBytes > $maxLiteralBytes) {
                        throw new RuntimeException('メールデータサイズが上限（50MB）を超えています。', 413);
                    }
                    $litData2 = $this->readExactBytes($litLen2);
                    $litIdx2 = count($literals);
                    $literals[$litIdx2] = $litData2;
                    $tail = $this->readLine();
                    $combined .= '<<LIT:' . $litIdx2 . '>>' . $tail;
                }
                $lines[] = $combined;
            } else {
                $lines[] = $line;
            }
        }

        return [
            'ok' => $ok,
            'status' => $statusLine,
            'lines' => $lines,
            'literals' => $literals,
        ];
    }

    public function listFolders(): array
    {
        $resp = $this->command('LIST "" "*"');
        if (!$resp['ok']) {
            throw new RuntimeException('フォルダ一覧の取得に失敗しました。', 502);
        }

        $folders = [];
        $seen = [];
        $customStatusCount = 0;
        foreach ($resp['lines'] as $line) {
            if (!preg_match('/^\*\s+LIST\s+\(([^)]*)\)\s+("([^"]*)"|NIL)\s+(.+)$/i', $line, $m)) {
                continue;
            }
            $flagsRaw = $m[1];
            $delim = ($m[2] === 'NIL') ? '.' : $m[3];
            $nameRaw = trim($m[4]);
            if (preg_match('/<<LIT:(\d+)>>/', $nameRaw, $lm)) {
                $name = $resp['literals'][(int)$lm[1]] ?? '';
            } elseif (strlen($nameRaw) >= 2 && $nameRaw[0] === '"' && $nameRaw[strlen($nameRaw) - 1] === '"') {
                $name = str_replace(['\\"', '\\\\'], ['"', '\\'], substr($nameRaw, 1, -1));
            } else {
                $name = $nameRaw;
            }

            if ($name === '' || isset($seen[$name])) {
                continue;
            }
            $seen[$name] = true;

            $flags = preg_split('/\s+/', trim($flagsRaw), -1, PREG_SPLIT_NO_EMPTY) ?: [];
            $isNoSelect = false;
            foreach ($flags as $f) {
                if (strcasecmp($f, '\Noselect') === 0) {
                    $isNoSelect = true;
                }
            }

            $role = self::detectFolderRole($name, $flags, $this->namespacePrefix);
            $decoded = NmMime::decodeModifiedUtf7($name);
            $displayName = self::humanFolderLabel($decoded, $role, $this->namespacePrefix, $delim);

            $status = ['messages' => 0, 'unseen' => 0, 'uidnext' => 0];
            if (!$isNoSelect) {
                if ($role !== 'custom' || $customStatusCount < 30) {
                    $status = $this->getFolderStatus($name);
                    if ($role === 'custom') {
                        $customStatusCount++;
                    }
                }
            }

            $folders[] = [
                'name' => $name,
                'displayName' => $displayName,
                'role' => $role,
                'delimiter' => $delim,
                'selectable' => !$isNoSelect,
                'messages' => $status['messages'],
                'unseen' => $status['unseen'],
                'uidnext' => $status['uidnext'],
            ];
        }

        // Sort system folders in Gmail order, then custom folders alphabetically
        $order = ['inbox' => 1, 'sent' => 2, 'drafts' => 3, 'archive' => 4, 'junk' => 5, 'trash' => 6, 'custom' => 99];
        usort($folders, static function (array $a, array $b) use ($order): int {
            $oa = $order[$a['role']] ?? 99;
            $ob = $order[$b['role']] ?? 99;
            if ($oa !== $ob) {
                return $oa <=> $ob;
            }
            return strcasecmp($a['displayName'], $b['displayName']);
        });

        return $folders;
    }

    private static function detectFolderRole(string $name, array $flags, string $prefix): string
    {
        if (strcasecmp($name, 'INBOX') === 0) {
            return 'inbox';
        }
        foreach ($flags as $f) {
            $fl = strtolower($f);
            if ($fl === '\sent') return 'sent';
            if ($fl === '\drafts') return 'drafts';
            if ($fl === '\trash') return 'trash';
            if ($fl === '\junk' || $fl === '\spam') return 'junk';
            if ($fl === '\archive' || $fl === '\all') return 'archive';
        }
        $bare = $name;
        if ($prefix !== '' && str_starts_with($bare, $prefix)) {
            $bare = substr($bare, strlen($prefix));
        }
        $decoded = strtolower(NmMime::decodeModifiedUtf7($bare));
        if (in_array($decoded, ['sent', 'sent items', 'sent messages', '送信済み', '送信済みアイテム', '送信箱'], true)) return 'sent';
        if (in_array($decoded, ['drafts', 'draft', '下書き'], true)) return 'drafts';
        if (in_array($decoded, ['trash', 'deleted', 'deleted items', 'deleted messages', 'bin', 'ゴミ箱', 'ごみ箱', '削除済み'], true)) return 'trash';
        if (in_array($decoded, ['junk', 'spam', 'bulk mail', 'junk e-mail', '迷惑メール'], true)) return 'junk';
        if (in_array($decoded, ['archive', 'all mail', 'アーカイブ'], true)) return 'archive';
        return 'custom';
    }

    private static function humanFolderLabel(string $decoded, string $role, string $prefix, string $delim): string
    {
        return match ($role) {
            'inbox' => '受信トレイ',
            'sent' => '送信済み',
            'drafts' => '下書き',
            'junk' => '迷惑メール',
            'trash' => 'ゴミ箱',
            'archive' => 'アーカイブ',
            default => (function () use ($decoded, $prefix, $delim): string {
                if ($prefix !== '' && str_starts_with($decoded, $prefix)) {
                    $decoded = substr($decoded, strlen($prefix));
                }
                return str_replace($delim, ' / ', $decoded);
            })(),
        };
    }

    public function getFolderStatus(string $folder): array
    {
        $resp = $this->command('STATUS ' . $this->quoteMailbox($folder) . ' (MESSAGES UNSEEN UIDNEXT)');
        $out = ['messages' => 0, 'unseen' => 0, 'uidnext' => 0];
        if (!$resp['ok']) {
            return $out;
        }
        foreach ($resp['lines'] as $line) {
            if (preg_match('/MESSAGES\s+(\d+)/i', $line, $m)) {
                $out['messages'] = (int)$m[1];
            }
            if (preg_match('/UNSEEN\s+(\d+)/i', $line, $m)) {
                $out['unseen'] = (int)$m[1];
            }
            if (preg_match('/UIDNEXT\s+(\d+)/i', $line, $m)) {
                $out['uidnext'] = (int)$m[1];
            }
        }
        return $out;
    }

    public function getQuota(): ?array
    {
        if (!$this->hasCapability('QUOTA')) {
            return null;
        }
        $resp = $this->command('GETQUOTAROOT "INBOX"');
        if (!$resp['ok']) {
            return null;
        }
        foreach ($resp['lines'] as $line) {
            if (preg_match('/\(\s*STORAGE\s+(\d+)\s+(\d+)\s*\)/i', $line, $m)) {
                $usedKb = (int)$m[1];
                $limitKb = (int)$m[2];
                return [
                    'usedBytes' => $usedKb * 1024,
                    'limitBytes' => $limitKb * 1024,
                    'percent' => $limitKb > 0 ? round(($usedKb / $limitKb) * 100, 1) : 0.0,
                ];
            }
        }
        return null;
    }

    public function selectFolder(string $folder, bool $readOnly = false): array
    {
        $verb = $readOnly ? 'EXAMINE' : 'SELECT';
        $resp = $this->command($verb . ' ' . $this->quoteMailbox($folder));
        if (!$resp['ok']) {
            throw new RuntimeException("フォルダ ({$folder}) を開けませんでした。", 404);
        }
        $this->selectedFolder = $folder;
        $exists = 0;
        $uidnext = 0;
        foreach ($resp['lines'] as $line) {
            if (preg_match('/^\*\s+(\d+)\s+EXISTS/i', $line, $m)) {
                $exists = (int)$m[1];
            }
            if (preg_match('/\[UIDNEXT\s+(\d+)\]/i', $line, $m)) {
                $uidnext = (int)$m[1];
            }
        }
        return ['exists' => $exists, 'uidnext' => $uidnext];
    }

    public function listMessages(string $folder, int $page = 1, int $limit = 30, string $filter = 'all', string $query = ''): array
    {
        $page = max(1, $page);
        $limit = max(1, min(100, $limit));
        $this->selectFolder($folder, true);

        $criteria = match ($filter) {
            'unseen' => 'UNSEEN',
            'flagged' => 'FLAGGED',
            default => 'ALL',
        };

        $query = trim(preg_replace('/[\r\n\0]+/', ' ', $query) ?? '');
        $localFilterQuery = '';
        $uids = [];

        if ($query !== '') {
            $isAscii = !preg_match('/[^\x20-\x7E]/', $query);
            $safeQ = '"' . str_replace(['\\', '"'], ['\\\\', '\\"'], $query) . '"';
            if ($isAscii) {
                $searchCmd = "UID SEARCH {$criteria} OR OR SUBJECT {$safeQ} FROM {$safeQ} TEXT {$safeQ}";
                $resp = $this->command($searchCmd);
                if ($resp['ok']) {
                    $uids = self::extractSearchUids($resp['lines']);
                } else {
                    $localFilterQuery = $query;
                }
            } else {
                // Try RFC 3501 CHARSET UTF-8 literal search; fall back to local decoded header filtering
                $searchOk = false;
                $resp = $this->commandWithLiterals("UID SEARCH CHARSET UTF-8 {$criteria} TEXT", [$query]);
                if ($resp['ok']) {
                    $uids = self::extractSearchUids($resp['lines']);
                    $searchOk = true;
                }
                if (!$searchOk) {
                    $localFilterQuery = $query;
                }
            }
        }

        if ($query === '' || $localFilterQuery !== '') {
            $resp = $this->command("UID SEARCH {$criteria}");
            if ($resp['ok']) {
                $uids = self::extractSearchUids($resp['lines']);
            }
        }

        // Newest messages first (highest UID first)
        rsort($uids, SORT_NUMERIC);

        if ($localFilterQuery !== '') {
            // Filter decoded headers locally across up to 250 most recent messages
            $scanUids = array_slice($uids, 0, 250);
            $fetchedAll = $scanUids !== [] ? $this->fetchMessageSummaries($scanUids) : [];
            $needle = mb_strtolower($localFilterQuery, 'UTF-8');
            $matched = array_values(array_filter($fetchedAll, static function (array $m) use ($needle): bool {
                $hay = mb_strtolower($m['subject'] . ' ' . $m['fromName'] . ' ' . $m['fromEmail'] . ' ' . $m['toText'], 'UTF-8');
                return str_contains($hay, $needle);
            }));
            $total = count($matched);
            $offset = ($page - 1) * $limit;
            return [
                'folder' => $folder,
                'total' => $total,
                'page' => $page,
                'limit' => $limit,
                'messages' => array_slice($matched, $offset, $limit),
            ];
        }

        $total = count($uids);
        $offset = ($page - 1) * $limit;
        $pageUids = array_slice($uids, $offset, $limit);
        $messages = $pageUids !== [] ? $this->fetchMessageSummaries($pageUids) : [];

        return [
            'folder' => $folder,
            'total' => $total,
            'page' => $page,
            'limit' => $limit,
            'messages' => $messages,
        ];
    }

    private static function extractSearchUids(array $lines): array
    {
        $uids = [];
        foreach ($lines as $line) {
            if (preg_match('/^\*\s+SEARCH\s*(.*)$/i', $line, $m)) {
                $nums = preg_split('/\s+/', trim($m[1]), -1, PREG_SPLIT_NO_EMPTY) ?: [];
                foreach ($nums as $n) {
                    if (ctype_digit($n)) {
                        $uids[] = (int)$n;
                    }
                }
            }
        }
        return $uids;
    }

    private function fetchMessageSummaries(array $uids): array
    {
        $uidSet = implode(',', array_map('intval', $uids));
        $fields = 'FROM TO SUBJECT DATE CONTENT-TYPE MESSAGE-ID';
        $resp = $this->command("UID FETCH {$uidSet} (UID FLAGS RFC822.SIZE BODYSTRUCTURE BODY.PEEK[HEADER.FIELDS ({$fields})])");
        if (!$resp['ok']) {
            return [];
        }

        $byUid = [];
        foreach ($resp['lines'] as $line) {
            if (!preg_match('/^\*\s+\d+\s+FETCH\s+\((.*)\)$/s', $line, $m)) {
                continue;
            }
            $inner = $m[1];
            if (!preg_match('/\bUID\s+(\d+)\b/i', $inner, $um)) {
                continue;
            }
            $uid = (int)$um[1];

            $flags = [];
            if (preg_match('/\bFLAGS\s+\(([^)]*)\)/i', $inner, $fm)) {
                $flags = preg_split('/\s+/', trim($fm[1]), -1, PREG_SPLIT_NO_EMPTY) ?: [];
            }
            $flagsLower = array_map('strtolower', $flags);

            $size = 0;
            if (preg_match('/\bRFC822\.SIZE\s+(\d+)/i', $inner, $sm)) {
                $size = (int)$sm[1];
            }

            $headerRaw = '';
            if (preg_match('/BODY\[HEADER\.FIELDS[^\]]*\]\s*\{\d+\}<<LIT:(\d+)>>/i', $inner, $lm)) {
                $headerRaw = $resp['literals'][(int)$lm[1]] ?? '';
            } elseif (preg_match_all('/<<LIT:(\d+)>>/', $inner, $allLm) && !empty($allLm[1])) {
                $lastIdx = (int)end($allLm[1]);
                $headerRaw = $resp['literals'][$lastIdx] ?? '';
            }

            $headers = NmMime::parseHeaderBlock($headerRaw);
            $fromList = NmMime::parseAddressList(NmMime::firstHeader($headers, 'from'));
            $toList = NmMime::parseAddressList(NmMime::firstHeader($headers, 'to'));
            $subject = NmMime::decodeMimeHeader(NmMime::firstHeader($headers, 'subject'));
            $dateRaw = NmMime::firstHeader($headers, 'date');
            $ctRaw = strtolower(NmMime::firstHeader($headers, 'content-type'));

            $hasAttachments = str_contains($ctRaw, 'multipart/mixed')
                || (bool)preg_match('/"ATTACHMENT"/i', $inner)
                || (bool)preg_match('/"FILENAME"/i', $inner);

            $fromPrimary = $fromList[0] ?? ['name' => '(不明)', 'email' => ''];
            $toNames = array_map(static fn(array $a): string => $a['name'] ?: $a['email'], $toList);

            $byUid[$uid] = [
                'uid' => $uid,
                'subject' => $subject !== '' ? $subject : '(件名なし)',
                'fromName' => $fromPrimary['name'] ?: $fromPrimary['email'],
                'fromEmail' => $fromPrimary['email'],
                'toText' => implode(', ', $toNames),
                'date' => $dateRaw,
                'timestamp' => NmMime::parseDateToTimestamp($dateRaw),
                'size' => $size,
                'seen' => in_array('\seen', $flagsLower, true),
                'flagged' => in_array('\flagged', $flagsLower, true),
                'answered' => in_array('\answered', $flagsLower, true),
                'draft' => in_array('\draft', $flagsLower, true),
                'hasAttachments' => $hasAttachments,
            ];
        }

        // Preserve requested UID order (newest first)
        $ordered = [];
        foreach ($uids as $uid) {
            if (isset($byUid[$uid])) {
                $ordered[] = $byUid[$uid];
            }
        }
        return $ordered;
    }

    public function getMessage(string $folder, int $uid, bool $markSeen = true, ?int $extractAttachmentIndex = null): array
    {
        if ($uid <= 0) {
            throw new InvalidArgumentException('無効なメッセージUIDです。');
        }
        $this->selectFolder($folder, !$markSeen);
        $resp = $this->command("UID FETCH {$uid} (UID FLAGS RFC822.SIZE BODY.PEEK[])");
        if (!$resp['ok']) {
            throw new RuntimeException('メッセージの取得に失敗しました。', 404);
        }

        $rawMessage = '';
        $flags = [];
        $size = 0;

        foreach ($resp['lines'] as $line) {
            if (preg_match('/\bFLAGS\s+\(([^)]*)\)/i', $line, $fm)) {
                $flags = preg_split('/\s+/', trim($fm[1]), -1, PREG_SPLIT_NO_EMPTY) ?: [];
            }
            if (preg_match('/\bRFC822\.SIZE\s+(\d+)/i', $line, $sm)) {
                $size = (int)$sm[1];
            }
            if (preg_match('/BODY\[\]\s*\{\d+\}<<LIT:(\d+)>>/i', $line, $lm)) {
                $rawMessage = $resp['literals'][(int)$lm[1]] ?? '';
            } elseif ($rawMessage === '' && preg_match_all('/<<LIT:(\d+)>>/', $line, $allLm) && !empty($allLm[1])) {
                foreach ($allLm[1] as $idxStr) {
                    $cand = $resp['literals'][(int)$idxStr] ?? '';
                    if (strlen($cand) > strlen($rawMessage)) {
                        $rawMessage = $cand;
                    }
                }
            }
        }

        if ($rawMessage === '') {
            throw new RuntimeException('指定されたメッセージが見つかりませんでした。', 404);
        }

        $flagsLower = array_map('strtolower', $flags);
        if ($markSeen && !in_array('\seen', $flagsLower, true)) {
            $this->command("UID STORE {$uid} +FLAGS.SILENT (\\Seen)");
            $flagsLower[] = '\seen';
        }

        $parsed = NmMime::parseRawMessage($rawMessage, $extractAttachmentIndex);
        $parsed['uid'] = $uid;
        $parsed['folder'] = $folder;
        $parsed['size'] = $size ?: strlen($rawMessage);
        $parsed['seen'] = in_array('\seen', $flagsLower, true);
        $parsed['flagged'] = in_array('\flagged', $flagsLower, true);
        $parsed['answered'] = in_array('\answered', $flagsLower, true);
        return $parsed;
    }

    public function updateFlags(string $folder, array $uids, string $action): void
    {
        $cleanUids = self::sanitizeUids($uids);
        $this->selectFolder($folder, false);
        $uidSet = implode(',', $cleanUids);
        $cmd = match ($action) {
            'seen' => "UID STORE {$uidSet} +FLAGS.SILENT (\\Seen)",
            'unseen' => "UID STORE {$uidSet} -FLAGS.SILENT (\\Seen)",
            'flag' => "UID STORE {$uidSet} +FLAGS.SILENT (\\Flagged)",
            'unflag' => "UID STORE {$uidSet} -FLAGS.SILENT (\\Flagged)",
            default => throw new InvalidArgumentException('不正なフラグ操作です。'),
        };
        $resp = $this->command($cmd);
        if (!$resp['ok']) {
            throw new RuntimeException('フラグの更新に失敗しました。', 502);
        }
    }

    public function moveMessages(string $sourceFolder, array $uids, string $targetFolder): void
    {
        $cleanUids = self::sanitizeUids($uids);
        if ($sourceFolder === $targetFolder) {
            return;
        }
        $this->selectFolder($sourceFolder, false);
        $uidSet = implode(',', $cleanUids);
        $quotedTarget = $this->quoteMailbox($targetFolder);

        if ($this->hasCapability('MOVE')) {
            $resp = $this->command("UID MOVE {$uidSet} {$quotedTarget}");
            if ($resp['ok']) {
                return;
            }
        }

        // Standard RFC 3501 fallback (Courier-IMAP, etc.): COPY + \Deleted + EXPUNGE
        $copyResp = $this->command("UID COPY {$uidSet} {$quotedTarget}");
        if (!$copyResp['ok']) {
            throw new RuntimeException("フォルダ ({$targetFolder}) への移動に失敗しました。", 502);
        }
        $this->expungeUids($uidSet);
    }

    public function deleteMessages(string $folder, array $uids, bool $permanent, ?string $trashFolder): void
    {
        $cleanUids = self::sanitizeUids($uids);
        if (!$permanent && $trashFolder !== null && $trashFolder !== '' && strcasecmp($folder, $trashFolder) !== 0) {
            $this->moveMessages($folder, $cleanUids, $trashFolder);
            return;
        }
        $this->selectFolder($folder, false);
        $this->expungeUids(implode(',', $cleanUids));
    }

    private function expungeUids(string $uidSet): void
    {
        $storeResp = $this->command("UID STORE {$uidSet} +FLAGS.SILENT (\\Deleted)");
        if (!$storeResp['ok']) {
            throw new RuntimeException('削除フラグの設定に失敗しました。', 502);
        }
        if ($this->hasCapability('UIDPLUS')) {
            $exp = $this->command("UID EXPUNGE {$uidSet}");
            if ($exp['ok']) {
                return;
            }
        }
        $this->command('EXPUNGE');
    }

    public function appendMessage(string $folder, string $rawMessage, array $flags = ['\Seen']): bool
    {
        if (!is_resource($this->fp)) {
            return false;
        }
        $allowedFlags = ['\Seen', '\Draft', '\Flagged', '\Answered'];
        $safeFlags = array_values(array_intersect($flags, $allowedFlags));
        $flagStr = '(' . implode(' ', $safeFlags) . ')';
        $len = strlen($rawMessage);
        $tag = $this->nextTag();
        $quoted = $this->quoteMailbox($folder);
        @fwrite($this->fp, "{$tag} APPEND {$quoted} {$flagStr} {{$len}}\r\n");
        $cont = $this->waitForContinuation($tag);
        if (!$cont['ok']) {
            return false;
        }
        @fwrite($this->fp, $rawMessage . "\r\n");
        $resp = $this->readTaggedResponse($tag);
        return $resp['ok'];
    }

    public function createFolder(string $displayName): string
    {
        $displayName = trim(preg_replace('/[\r\n\0]+/', '', $displayName) ?? '');
        if ($displayName === '' || strlen($displayName) > 100) {
            throw new InvalidArgumentException('フォルダ名が不正です。');
        }
        $encoded = NmMime::encodeModifiedUtf7($displayName);
        $fullName = ($this->namespacePrefix !== '' && !str_starts_with($encoded, $this->namespacePrefix))
            ? $this->namespacePrefix . $encoded
            : $encoded;
        $resp = $this->command('CREATE ' . $this->quoteMailbox($fullName));
        if (!$resp['ok']) {
            throw new RuntimeException('フォルダの作成に失敗しました。', 502);
        }
        // Best-effort subscribe
        $this->command('SUBSCRIBE ' . $this->quoteMailbox($fullName));
        return $fullName;
    }

    private static function sanitizeUids(array $uids): array
    {
        $out = [];
        foreach ($uids as $u) {
            $int = filter_var($u, FILTER_VALIDATE_INT);
            if ($int !== false && $int > 0) {
                $out[] = (int)$int;
            }
        }
        $out = array_values(array_unique($out));
        if ($out === []) {
            throw new InvalidArgumentException('対象メッセージが指定されていません。');
        }
        return $out;
    }
}

// ============================================================================
// 6. Pure-PHP SMTP Client (RFC 5321 / 4954 / 5322, Zero-Mojibake UTF-8 MIME)
// ============================================================================
final class NmSmtpClient
{
    public static function buildRawMessage(array $params): array
    {
        $fromEmail = NmDnsResolver::validateEmail((string)($params['fromEmail'] ?? ''));
        $fromName = trim(preg_replace('/[\r\n\0]+/', ' ', (string)($params['fromName'] ?? '')) ?? '');
        $toList = self::parseRecipientInput((string)($params['to'] ?? ''));
        $ccList = self::parseRecipientInput((string)($params['cc'] ?? ''));
        $bccList = self::parseRecipientInput((string)($params['bcc'] ?? ''));

        $allRecipients = array_values(array_unique(array_merge($toList, $ccList, $bccList)));
        if ($allRecipients === [] && empty($params['allowEmptyRecipients'])) {
            throw new InvalidArgumentException('宛先（To）を1件以上入力してください。');
        }

        $subject = trim(preg_replace('/[\r\n\0]+/', ' ', (string)($params['subject'] ?? '')) ?? '');
        $body = str_replace(["\r\n", "\r"], "\n", (string)($params['body'] ?? ''));
        $inReplyTo = self::sanitizeMessageId((string)($params['inReplyTo'] ?? ''));
        $references = self::sanitizeReferences((string)($params['references'] ?? ''));
        $attachments = is_array($params['attachments'] ?? null) ? $params['attachments'] : [];

        $domain = substr($fromEmail, (int)strrpos($fromEmail, '@') + 1);
        $msgId = '<' . bin2hex(random_bytes(12)) . '.' . time() . '@' . $domain . '>';
        $fromHeader = $fromName !== ''
            ? NmMime::encodeMimeHeader($fromName) . ' <' . $fromEmail . '>'
            : $fromEmail;

        $headers = [
            'Date: ' . gmdate('D, d M Y H:i:s +0000'),
            'From: ' . $fromHeader,
            'To: ' . implode(', ', $toList),
        ];
        if ($ccList !== []) {
            $headers[] = 'Cc: ' . implode(', ', $ccList);
        }
        $headers[] = 'Subject: ' . NmMime::encodeMimeHeader($subject);
        $headers[] = 'Message-ID: ' . $msgId;
        if ($inReplyTo !== '') {
            $headers[] = 'In-Reply-To: ' . $inReplyTo;
        }
        if ($references !== '') {
            $headers[] = 'References: ' . $references;
        }
        $headers[] = 'MIME-Version: 1.0';
        $headers[] = 'X-Mailer: NeonMail/1.0';

        $bodyCrlf = str_replace("\n", "\r\n", $body);
        $encodedText = chunk_split(base64_encode($bodyCrlf), 76, "\r\n");

        if ($attachments === []) {
            $headers[] = 'Content-Type: text/plain; charset=UTF-8';
            $headers[] = 'Content-Transfer-Encoding: base64';
            $raw = implode("\r\n", $headers) . "\r\n\r\n" . $encodedText;
        } else {
            $boundary = '----=_NeonMail_' . bin2hex(random_bytes(12));
            $headers[] = 'Content-Type: multipart/mixed; boundary="' . $boundary . '"';
            $parts = [];
            $parts[] = "--{$boundary}\r\n"
                . "Content-Type: text/plain; charset=UTF-8\r\n"
                . "Content-Transfer-Encoding: base64\r\n\r\n"
                . $encodedText;

            $totalAttachSize = 0;
            foreach ($attachments as $att) {
                if (!is_array($att) || empty($att['data'])) {
                    continue;
                }
                $bin = base64_decode((string)$att['data'], true);
                if ($bin === false) {
                    continue;
                }
                $totalAttachSize += strlen($bin);
                if ($totalAttachSize > 20971520) {
                    throw new InvalidArgumentException('添付ファイルの合計サイズは20MB以内にしてください。');
                }
                $fname = basename(str_replace(["\0", "\r", "\n", '\\', '/'], '_', (string)($att['name'] ?? 'file.bin')));
                $mime = preg_match('/^[a-zA-Z0-9.+_\-]+\/[a-zA-Z0-9.+_\-]+$/', (string)($att['type'] ?? ''))
                    ? (string)$att['type']
                    : 'application/octet-stream';
                $encodedName = NmMime::encodeMimeHeader($fname);
                $rfc2231Name = rawurlencode($fname);
                $parts[] = "--{$boundary}\r\n"
                    . "Content-Type: {$mime}; name=\"{$encodedName}\"\r\n"
                    . "Content-Transfer-Encoding: base64\r\n"
                    . "Content-Disposition: attachment; filename=\"{$encodedName}\"; filename*=UTF-8''{$rfc2231Name}\r\n\r\n"
                    . chunk_split(base64_encode($bin), 76, "\r\n");
            }
            $parts[] = "--{$boundary}--\r\n";
            $raw = implode("\r\n", $headers) . "\r\n\r\n" . implode('', $parts);
        }

        return [
            'raw' => $raw,
            'from' => $fromEmail,
            'recipients' => $allRecipients,
            'messageId' => $msgId,
        ];
    }

    public static function send(
        string $host,
        int $port,
        string $encryption,
        bool $verifyPeer,
        string $user,
        string $password,
        string $fromEmail,
        array $recipients,
        string $rawMessage,
        int $timeout = 15
    ): void {
        $pinned = NmDnsResolver::validateAndPinTarget($host, $port);
        $scheme = ($encryption === 'ssl') ? 'ssl' : 'tcp';
        $ctx = stream_context_create([
            'ssl' => [
                'verify_peer' => $verifyPeer,
                'verify_peer_name' => $verifyPeer,
                'allow_self_signed' => !$verifyPeer,
                'peer_name' => $pinned['host'],
                'SNI_enabled' => true,
            ],
        ]);

        $errno = 0;
        $errstr = '';
        $fp = @stream_socket_client(
            "{$scheme}://{$pinned['ip']}:{$pinned['port']}",
            $errno,
            $errstr,
            $timeout,
            STREAM_CLIENT_CONNECT,
            $ctx
        );
        if (!is_resource($fp)) {
            throw new RuntimeException("SMTPサーバー ({$pinned['host']}:{$port}) へ接続できませんでした: {$errstr}", 502);
        }
        stream_set_timeout($fp, $timeout);

        try {
            self::expectCode($fp, [220], 'SMTP接続挨拶');
            $ehloHost = preg_replace('/[^a-zA-Z0-9.\-]/', '', (string)($_SERVER['SERVER_NAME'] ?? 'localhost')) ?: 'localhost';
            $ehloResp = self::smtpCmd($fp, "EHLO {$ehloHost}", [250]);

            if ($encryption === 'starttls') {
                self::smtpCmd($fp, 'STARTTLS', [220]);
                $crypto = @stream_socket_enable_crypto($fp, true, STREAM_CRYPTO_METHOD_TLSv1_2_CLIENT | STREAM_CRYPTO_METHOD_TLSv1_3_CLIENT);
                if ($crypto !== true) {
                    throw new RuntimeException('SMTP STARTTLS 暗号化に失敗しました。', 502);
                }
                $ehloResp = self::smtpCmd($fp, "EHLO {$ehloHost}", [250]);
            }

            // Authenticate (prefer PLAIN, fallback to LOGIN)
            if (stripos($ehloResp, 'PLAIN') !== false) {
                $authToken = base64_encode("\0{$user}\0{$password}");
                self::smtpCmd($fp, "AUTH PLAIN {$authToken}", [235]);
            } else {
                self::smtpCmd($fp, 'AUTH LOGIN', [334]);
                self::smtpCmd($fp, base64_encode($user), [334]);
                self::smtpCmd($fp, base64_encode($password), [235]);
            }

            self::smtpCmd($fp, "MAIL FROM:<{$fromEmail}>", [250]);
            foreach ($recipients as $rcpt) {
                self::smtpCmd($fp, "RCPT TO:<{$rcpt}>", [250, 251]);
            }
            self::smtpCmd($fp, 'DATA', [354]);

            // RFC 5321 §4.5.2 dot-stuffing
            $stuffed = preg_replace('/^\./m', '..', $rawMessage) ?? $rawMessage;
            if (!str_ends_with($stuffed, "\r\n")) {
                $stuffed .= "\r\n";
            }
            @fwrite($fp, $stuffed . ".\r\n");
            self::expectCode($fp, [250], 'メールデータ送信');
            @fwrite($fp, "QUIT\r\n");
        } finally {
            @fclose($fp);
        }
    }

    private static function smtpCmd($fp, string $cmd, array $expectedCodes): string
    {
        if (@fwrite($fp, $cmd . "\r\n") === false) {
            throw new RuntimeException('SMTPコマンドの送信に失敗しました。', 502);
        }
        return self::expectCode($fp, $expectedCodes, explode(' ', $cmd)[0]);
    }

    private static function expectCode($fp, array $expectedCodes, string $stage): string
    {
        $full = '';
        $code = 0;
        while (($line = fgets($fp)) !== false) {
            $full .= $line;
            if (preg_match('/^(\d{3})([ \-])/', $line, $m)) {
                $code = (int)$m[1];
                if ($m[2] === ' ') {
                    break;
                }
            } else {
                break;
            }
        }
        if (!in_array($code, $expectedCodes, true)) {
            $detail = trim(preg_replace('/\s+/', ' ', $full) ?? '');
            throw new RuntimeException("SMTPエラー ({$stage}): {$detail}", 502);
        }
        return $full;
    }

    private static function parseRecipientInput(string $input): array
    {
        $out = [];
        $parts = preg_split('/[,;]+/', $input) ?: [];
        foreach ($parts as $p) {
            $p = trim($p);
            if ($p === '') {
                continue;
            }
            if (preg_match('/<([^<>]+)>/', $p, $m)) {
                $p = trim($m[1]);
            }
            $validated = NmDnsResolver::validateEmail($p);
            if (filter_var($validated, FILTER_VALIDATE_EMAIL) === false) {
                throw new InvalidArgumentException("宛先メールアドレスが不正です: {$p}");
            }
            $out[] = $validated;
        }
        return array_values(array_unique($out));
    }

    private static function sanitizeMessageId(string $id): string
    {
        $id = trim(preg_replace('/[\r\n\0]+/', '', $id) ?? '');
        return preg_match('/^<[^<>\s]+>$/', $id) ? $id : '';
    }

    private static function sanitizeReferences(string $refs): string
    {
        $refs = trim(preg_replace('/[\r\n\0]+/', ' ', $refs) ?? '');
        if ($refs === '') {
            return '';
        }
        preg_match_all('/<[^<>\s]+>/', $refs, $m);
        return implode(' ', array_slice($m[0] ?? [], -12));
    }
}

// ============================================================================
// 7. PWA Assets (PNG Icons, SVG Favicon, OGP Image, Manifest, SW) & SEO/LLMO
// ============================================================================
function nm_serve_icon_png(int $size, bool $maskable): never
{
    $size = in_array($size, [180, 192, 512], true) ? $size : 192;
    header('Content-Type: image/png');
    header('Cache-Control: public, max-age=604800, immutable');

    if (function_exists('imagecreatetruecolor')) {
        // 2x supersampling for razor-sharp anti-aliased geometry (no imagedestroy() for PHP 8.5 safety!)
        $ss = $size * 2;
        $src = imagecreatetruecolor($ss, $ss);
        imagealphablending($src, true);
        imagesavealpha($src, true);

        $bg = imagecolorallocate($src, 11, 87, 208);      // #0b57d0
        $bgDark = imagecolorallocate($src, 8, 66, 160);  // #0842a0
        $white = imagecolorallocate($src, 255, 255, 255);
        $accent = imagecolorallocate($src, 211, 227, 253); // #d3e3fd
        $flap = imagecolorallocate($src, 11, 87, 208);

        imagefilledrectangle($src, 0, 0, $ss, $ss, $bg);
        // Subtle diagonal depth band
        imagefilledpolygon($src, [0, (int)($ss * 0.62), $ss, (int)($ss * 0.34), $ss, $ss, 0, $ss], $bgDark);

        // Envelope geometry (respect safe zone when maskable)
        $padX = $maskable ? (int)($ss * 0.22) : (int)($ss * 0.14);
        $padY = $maskable ? (int)($ss * 0.28) : (int)($ss * 0.22);
        $x1 = $padX;
        $y1 = $padY;
        $x2 = $ss - $padX;
        $y2 = $ss - $padY;
        $cx = (int)(($x1 + $x2) / 2);
        $cy = (int)($y1 + ($y2 - $y1) * 0.56);

        // White envelope body
        imagefilledrectangle($src, $x1, $y1, $x2, $y2, $white);
        // Soft lower fold shading
        imagefilledpolygon($src, [$x1, $y2, $cx, $cy - (int)($ss * 0.04), $x2, $y2], $accent);
        // Top V-fold cutout
        $stroke = max(6, (int)($ss * 0.045));
        imagefilledpolygon($src, [
            $x1, $y1,
            $x1 + (int)($stroke * 1.4), $y1,
            $cx, $cy - $stroke,
            $x2 - (int)($stroke * 1.4), $y1,
            $x2, $y1,
            $x2, $y1 + (int)($stroke * 1.1),
            $cx, $cy + (int)($stroke * 0.45),
            $x1, $y1 + (int)($stroke * 1.1),
        ], $flap);

        $dst = imagecreatetruecolor($size, $size);
        imagealphablending($dst, false);
        imagesavealpha($dst, true);
        imagecopyresampled($dst, $src, 0, 0, 0, 0, $size, $size, $ss, $ss);
        imagepng($dst, null, 9);
        unset($dst, $src);
        exit;
    }

    // Minimal 1x1 blue PNG fallback if GD is absent
    echo base64_decode('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkYPhfDwAChwGA60e6kgAAAABJRU5ErkJggg==');
    exit;
}

function nm_serve_og_png(): never
{
    header('Content-Type: image/png');
    header('Cache-Control: public, max-age=604800, immutable');

    if (function_exists('imagecreatetruecolor')) {
        $w = 1200;
        $h = 630;
        $img = imagecreatetruecolor($w, $h);
        imagealphablending($img, true);

        $bg = imagecolorallocate($img, 246, 248, 252);
        $card = imagecolorallocate($img, 255, 255, 255);
        $border = imagecolorallocate($img, 218, 224, 234);
        $blue = imagecolorallocate($img, 11, 87, 208);
        $blueSoft = imagecolorallocate($img, 211, 227, 253);
        $ink = imagecolorallocate($img, 31, 31, 31);
        $muted = imagecolorallocate($img, 68, 71, 70);
        $white = imagecolorallocate($img, 255, 255, 255);

        imagefilledrectangle($img, 0, 0, $w, $h, $bg);
        // Clean outer mail workspace preview card
        imagefilledrectangle($img, 70, 64, $w - 70, $h - 64, $card);
        imagerectangle($img, 70, 64, $w - 70, $h - 64, $border);
        // Left sidebar strip
        imagefilledrectangle($img, 71, 65, 310, $h - 65, $bg);
        // Compose pill
        imagefilledrectangle($img, 96, 170, 270, 222, $blueSoft);
        // Brand emblem
        imagefilledrectangle($img, 96, 94, 152, 138, $blue);
        imagefilledpolygon($img, [96, 94, 124, 118, 152, 94, 152, 102, 124, 126, 96, 102], $white);

        // Simulated clean inbox rows on right
        for ($i = 0; $i < 5; $i++) {
            $ry = 175 + $i * 68;
            $rowBg = ($i === 0) ? $blueSoft : $white;
            imagefilledrectangle($img, 340, $ry, $w - 100, $ry + 54, $rowBg);
            imagerectangle($img, 340, $ry, $w - 100, $ry + 54, $border);
            imagefilledellipse($img, 372, $ry + 27, 22, 22, ($i === 0) ? $blue : $border);
            imagefilledrectangle($img, 404, $ry + 18, 560, $ry + 34, ($i === 0) ? $ink : $muted);
            imagefilledrectangle($img, 590, $ry + 18, 960 - ($i * 35), $ry + 34, $border);
        }

        // Crisp banner heading (built-in font 5 scaled / clean)
        imagestring($img, 5, 168, 106, 'NeonMail', $ink);
        imagestring($img, 5, 344, 100, 'NeonMail - Modern Single-File PHP Webmail PWA', $blue);
        imagestring($img, 4, 344, 130, 'IMAP / SMTP  |  PTR Auto-Discovery  |  Multi-Account  |  Zero Mojibake', $muted);

        imagepng($img, null, 9);
        unset($img);
        exit;
    }

    nm_serve_icon_png(512, false);
}

function nm_serve_favicon_svg(): never
{
    header('Content-Type: image/svg+xml; charset=UTF-8');
    header('Cache-Control: public, max-age=604800, immutable');
    echo '<?xml version="1.0" encoding="UTF-8"?>'
        . '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" width="64" height="64">'
        . '<rect width="64" height="64" rx="14" fill="#0b57d0"/>'
        . '<rect x="10" y="16" width="44" height="32" rx="4" fill="#ffffff"/>'
        . '<path d="M12 19 L32 35 L52 19" fill="none" stroke="#0b57d0" stroke-width="4.5" stroke-linecap="round" stroke-linejoin="round"/>'
        . '</svg>';
    exit;
}

function nm_serve_manifest(): never
{
    $base = nm_base_url();
    header('Content-Type: application/manifest+json; charset=UTF-8');
    header('Cache-Control: public, max-age=3600');
    echo json_encode([
        'id' => $base,
        'name' => 'NeonMail — モダンWebメール',
        'short_name' => 'NeonMail',
        'description' => '1つのPHPファイルで動作するGmail風のモダンWebメールPWA。PTRレコード自動解決、マルチアカウント切替、文字化け対策、キーボードショートカット対応。',
        'lang' => 'ja',
        'dir' => 'ltr',
        'start_url' => $base,
        'scope' => './',
        'display' => 'standalone',
        'display_override' => ['window-controls-overlay', 'fullscreen', 'standalone'],
        'orientation' => 'any',
        'theme_color' => '#0b57d0',
        'background_color' => '#ffffff',
        'categories' => ['productivity', 'utilities'],
        'icons' => [
            ['src' => $base . '?pwa=icon&size=192', 'sizes' => '192x192', 'type' => 'image/png', 'purpose' => 'any'],
            ['src' => $base . '?pwa=icon&size=512', 'sizes' => '512x512', 'type' => 'image/png', 'purpose' => 'any'],
            ['src' => $base . '?pwa=icon&size=512&maskable=1', 'sizes' => '512x512', 'type' => 'image/png', 'purpose' => 'maskable'],
            ['src' => $base . '?pwa=favicon', 'sizes' => 'any', 'type' => 'image/svg+xml', 'purpose' => 'any'],
        ],
        'shortcuts' => [
            [
                'name' => '受信トレイ',
                'short_name' => '受信トレイ',
                'url' => $base . '#inbox',
                'icons' => [['src' => $base . '?pwa=icon&size=192', 'sizes' => '192x192', 'type' => 'image/png']],
            ],
            [
                'name' => '新規メール作成',
                'short_name' => '作成',
                'url' => $base . '#compose',
                'icons' => [['src' => $base . '?pwa=icon&size=192', 'sizes' => '192x192', 'type' => 'image/png']],
            ],
        ],
    ], JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_PRETTY_PRINT);
    exit;
}

function nm_serve_service_worker(): never
{
    header('Content-Type: application/javascript; charset=UTF-8');
    header('Service-Worker-Allowed: ./');
    header('Cache-Control: no-cache');
    echo <<<'JS'
const CACHE_NAME = 'neonmail-shell-v1';
const SHELL_URLS = ['./', '?pwa=manifest', '?pwa=favicon', '?pwa=icon&size=192'];

self.addEventListener('install', (event) => {
  event.waitUntil(
    caches.open(CACHE_NAME)
      .then((cache) => cache.addAll(SHELL_URLS).catch(() => undefined))
      .then(() => self.skipWaiting())
  );
});

self.addEventListener('activate', (event) => {
  event.waitUntil(
    caches.keys()
      .then((keys) => Promise.all(keys.filter((k) => k !== CACHE_NAME).map((k) => caches.delete(k))))
      .then(() => self.clients.claim())
  );
});

self.addEventListener('fetch', (event) => {
  const req = event.request;
  if (req.method !== 'GET') return;
  const url = new URL(req.url);
  // Never cache API calls or credential URLs
  if (url.searchParams.has('api') || url.searchParams.has('user') || url.searchParams.has('password')) {
    return;
  }
  if (url.searchParams.get('pwa') === 'icon' || url.searchParams.get('pwa') === 'favicon') {
    event.respondWith(
      caches.match(req).then((cached) => cached || fetch(req).then((res) => {
        if (res.ok) {
          const clone = res.clone();
          caches.open(CACHE_NAME).then((c) => c.put(req, clone));
        }
        return res;
      }))
    );
    return;
  }
  if (req.mode === 'navigate') {
    event.respondWith(
      fetch(req).catch(() => caches.match('./') || new Response('Offline', { status: 503, headers: { 'Content-Type': 'text/plain; charset=utf-8' } }))
    );
  }
});
JS;
    exit;
}

function nm_serve_meta(string $type): never
{
    $scheme = nm_is_https() ? 'https' : 'http';
    $rawHost = (string)($_SERVER['HTTP_HOST'] ?? $_SERVER['SERVER_NAME'] ?? 'localhost');
    $hostWithPort = preg_match('/^[a-zA-Z0-9.\-:\[\]]{1,253}$/', $rawHost) ? $rawHost : 'localhost';
    $hostOnly = strtolower(preg_replace('/:\d+$/', '', $hostWithPort) ?? 'localhost');
    $appRoot = $scheme . '://' . $hostWithPort . '/';

    if ($type === 'robots') {
        header('Content-Type: text/plain; charset=UTF-8');
        header('Cache-Control: public, max-age=86400');
        echo "User-agent: *\nAllow: /\nDisallow: /*?api=\nDisallow: /*?user=\nDisallow: /*password=\n\nSitemap: {$appRoot}?meta=sitemap\n# LLMs.txt: {$appRoot}?meta=llms\n";
        exit;
    }
    if ($type === 'sitemap') {
        header('Content-Type: application/xml; charset=UTF-8');
        header('Cache-Control: public, max-age=86400');
        $today = gmdate('Y-m-d');
        $safeRoot = htmlspecialchars($appRoot, ENT_XML1, 'UTF-8');
        echo "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
            . "<urlset xmlns=\"http://www.sitemaps.org/schemas/sitemap/0.9\">\n"
            . "  <url><loc>{$safeRoot}</loc><lastmod>{$today}</lastmod><changefreq>weekly</changefreq><priority>1.0</priority></url>\n"
            . "</urlset>\n";
        exit;
    }
    if ($type === 'llms') {
        header('Content-Type: text/plain; charset=UTF-8');
        header('Cache-Control: public, max-age=86400');
        echo "# NeonMail\n\n"
            . "> 1つのPHPファイル（index.php）のみでデプロイ可能なGmail風のモダンWebメールPWA。\n\n"
            . "## 主な機能\n"
            . "- 単一PHPファイル完結（外部ライブラリ不要、PHP 8.1〜8.5対応、純PHP IMAP4rev1 / SMTP / MIME実装）\n"
            . "- CORS対応（Access-Control-Allow-Origin: *）\n"
            . "- デフォルトIMAP/SMTPサーバーをメールアドレスのドメインIPの逆引きPTRレコードから自動検出\n"
            . "- マルチアカウント管理＆ワンクリック切替（接続情報はブラウザのlocalStorageに保存）\n"
            . "- クエリパラメータ自動接続（?user=...&password=...、接続後URLから認証情報を自動除去）\n"
            . "- 日本語メール完全文字化け対策（ISO-2022-JP-MS / Shift_JIS(CP932) / EUC-JP / UTF-8 / RFC 2047 / RFC 2231 / Modified UTF-7）\n"
            . "- フルスクリーンPWA、ライト/ダークモード、Gmail互換キーボードショートカット、タブ復帰時の自動新着確認\n"
            . "- サンドボックスHTMLレンダリング、外部トラッキング画像ブロック、SSRF・コマンドインジェクション対策\n\n"
            . "## Resources\n"
            . "- [Web App]({$appRoot}): NeonMail メインアプリケーション\n"
            . "- [Web App Manifest]({$appRoot}?pwa=manifest): PWAマニフェスト\n"
            . "- [AI Catalog (ARD)]({$appRoot}?meta=ard): Agentic Resource Discovery マニフェスト\n"
            . "- [Sitemap]({$appRoot}?meta=sitemap): XMLサイトマップ\n";
        exit;
    }
    if ($type === 'ard') {
        header('Content-Type: application/ai-catalog+json; charset=UTF-8');
        header('Cache-Control: public, max-age=3600');
        $publisher = preg_replace('/[^a-zA-Z0-9.\-]/', '', $hostOnly) ?: 'localhost';
        echo json_encode([
            'specVersion' => '0.9',
            'host' => [
                'displayName' => 'NeonMail',
                'documentationUrl' => $appRoot . '?meta=llms',
                'logoUrl' => $appRoot . '?pwa=icon&size=192',
            ],
            'entries' => [
                [
                    'identifier' => "urn:air:{$publisher}:neonmail:agent-skills",
                    'type' => 'text/markdown; profile="urn:air:agent-skills"',
                    'displayName' => 'NeonMail Webmail Documentation',
                    'description' => 'Single-file PHP modern Gmail-like Webmail PWA with PTR auto-discovery, multi-account switching, and Japanese zero-mojibake MIME support.',
                    'version' => '1.0.0',
                    'url' => $appRoot . '?meta=llms',
                    'representativeQueries' => [
                        'Single-file PHP Gmail-like webmail PWA',
                        'IMAP SMTP webmail with automatic reverse PTR server discovery',
                        'Japanese email client without mojibake ISO-2022-JP Shift_JIS UTF-8',
                        'Multi-account browser webmail with keyboard shortcuts',
                    ],
                ],
            ],
        ], JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_PRETTY_PRINT);
        exit;
    }
    http_response_code(404);
    exit;
}

// Dispatch well-known / root static-equivalent paths when routed through index.php
$reqPath = strtolower((string)(parse_url((string)($_SERVER['REQUEST_URI'] ?? '/'), PHP_URL_PATH) ?: '/'));
if ($reqPath === '/robots.txt') {
    nm_serve_meta('robots');
} elseif ($reqPath === '/sitemap.xml') {
    nm_serve_meta('sitemap');
} elseif ($reqPath === '/llms.txt') {
    nm_serve_meta('llms');
} elseif ($reqPath === '/.well-known/ai-catalog.json' || $reqPath === '/.well-known/ard.json') {
    nm_serve_meta('ard');
} elseif ($reqPath === '/favicon.ico') {
    nm_serve_favicon_svg();
}

// Dispatch PWA & Meta query routes before API/HTML
if (isset($_GET['pwa'])) {
    $pwa = (string)$_GET['pwa'];
    match ($pwa) {
        'manifest' => nm_serve_manifest(),
        'sw' => nm_serve_service_worker(),
        'icon' => nm_serve_icon_png((int)($_GET['size'] ?? 192), (string)($_GET['maskable'] ?? '0') === '1'),
        'og' => nm_serve_og_png(),
        'favicon' => nm_serve_favicon_svg(),
        default => (static function (): never { http_response_code(404); exit; })(),
    };
}

if (isset($_GET['meta'])) {
    nm_serve_meta((string)$_GET['meta']);
}

// ============================================================================
// 8. JSON API Router (?api=<action>)
// ============================================================================
function nm_extract_connection_config(array $body): array
{
    $user = NmDnsResolver::validateEmail((string)($body['user'] ?? ''));
    $password = (string)($body['password'] ?? '');
    if ($password === '') {
        throw new InvalidArgumentException('パスワードを入力してください。');
    }

    $imapHost = trim((string)($body['imapHost'] ?? ''));
    $smtpHost = trim((string)($body['smtpHost'] ?? ''));
    $resolved = null;

    if ($imapHost === '' || $smtpHost === '') {
        $resolved = NmDnsResolver::resolveMailServerFromEmail($user);
        if ($imapHost === '') {
            $imapHost = $resolved['host'];
        }
        if ($smtpHost === '') {
            $smtpHost = $resolved['host'];
        }
    }

    $imapPort = (int)($body['imapPort'] ?? 993);
    if ($imapPort <= 0) $imapPort = 993;
    $imapEnc = strtolower(trim((string)($body['imapEnc'] ?? 'ssl')));
    if (!in_array($imapEnc, ['ssl', 'starttls', 'none'], true)) $imapEnc = 'ssl';

    $smtpPort = (int)($body['smtpPort'] ?? 465);
    if ($smtpPort <= 0) $smtpPort = 465;
    $smtpEnc = strtolower(trim((string)($body['smtpEnc'] ?? 'ssl')));
    if (!in_array($smtpEnc, ['ssl', 'starttls', 'none'], true)) $smtpEnc = 'ssl';

    $verifyPeer = !isset($body['verifyPeer']) || (bool)$body['verifyPeer'];

    return [
        'user' => $user,
        'password' => $password,
        'imapHost' => $imapHost,
        'imapPort' => $imapPort,
        'imapEnc' => $imapEnc,
        'smtpHost' => $smtpHost,
        'smtpPort' => $smtpPort,
        'smtpEnc' => $smtpEnc,
        'verifyPeer' => $verifyPeer,
        'resolved' => $resolved,
    ];
}

function nm_find_folder_by_role(array $folders, string $role): ?string
{
    foreach ($folders as $f) {
        if (($f['role'] ?? '') === $role && !empty($f['selectable'])) {
            return (string)$f['name'];
        }
    }
    return null;
}

if (isset($_GET['api'])) {
    $action = (string)$_GET['api'];
    try {
        if (strtoupper($_SERVER['REQUEST_METHOD'] ?? 'GET') !== 'POST') {
            nm_json_response(['ok' => false, 'error' => 'APIリクエストにはPOSTを使用してください。'], 405);
        }

        $body = nm_parse_json_body();

        if ($action === 'resolve') {
            $email = trim((string)($body['email'] ?? $body['user'] ?? ''));
            if ($email === '') {
                throw new InvalidArgumentException('メールアドレスまたはドメインを入力してください。');
            }
            $info = NmDnsResolver::resolveMailServerFromEmail($email);
            nm_json_response([
                'ok' => true,
                'resolved' => $info,
                'defaults' => [
                    'imapHost' => $info['host'],
                    'imapPort' => 993,
                    'imapEnc' => 'ssl',
                    'smtpHost' => $info['host'],
                    'smtpPort' => 465,
                    'smtpEnc' => 'ssl',
                ],
            ]);
        }

        $cfg = nm_extract_connection_config($body);

        if ($action === 'connect') {
            $imap = new NmImapClient();
            $imap->connect($cfg['imapHost'], $cfg['imapPort'], $cfg['imapEnc'], $cfg['verifyPeer']);
            $imap->login($cfg['user'], $cfg['password']);
            $folders = $imap->listFolders();
            $quota = $imap->getQuota();
            $inbox = nm_find_folder_by_role($folders, 'inbox') ?? 'INBOX';
            $list = $imap->listMessages($inbox, 1, 30, 'all', '');
            $imap->disconnect();

            nm_json_response([
                'ok' => true,
                'server' => [
                    'imapHost' => $cfg['imapHost'],
                    'imapPort' => $cfg['imapPort'],
                    'imapEnc' => $cfg['imapEnc'],
                    'smtpHost' => $cfg['smtpHost'],
                    'smtpPort' => $cfg['smtpPort'],
                    'smtpEnc' => $cfg['smtpEnc'],
                    'resolved' => $cfg['resolved'],
                ],
                'folders' => $folders,
                'quota' => $quota,
                'initialList' => $list,
            ]);
        }

        if ($action === 'folders') {
            $imap = new NmImapClient();
            $imap->connect($cfg['imapHost'], $cfg['imapPort'], $cfg['imapEnc'], $cfg['verifyPeer']);
            $imap->login($cfg['user'], $cfg['password']);
            $folders = $imap->listFolders();
            $quota = $imap->getQuota();
            $imap->disconnect();
            nm_json_response(['ok' => true, 'folders' => $folders, 'quota' => $quota]);
        }

        if ($action === 'list') {
            $folder = (string)($body['folder'] ?? 'INBOX');
            $page = (int)($body['page'] ?? 1);
            $limit = (int)($body['limit'] ?? 30);
            $filter = (string)($body['filter'] ?? 'all');
            $query = (string)($body['query'] ?? '');

            $imap = new NmImapClient();
            $imap->connect($cfg['imapHost'], $cfg['imapPort'], $cfg['imapEnc'], $cfg['verifyPeer']);
            $imap->login($cfg['user'], $cfg['password']);
            $result = $imap->listMessages($folder, $page, $limit, $filter, $query);
            $status = $imap->getFolderStatus($folder);
            $imap->disconnect();
            $result['status'] = $status;
            nm_json_response(['ok' => true] + $result);
        }

        if ($action === 'sync') {
            $folder = (string)($body['folder'] ?? 'INBOX');
            $force = !empty($body['force']);
            $page = (int)($body['page'] ?? 1);
            $limit = (int)($body['limit'] ?? 30);
            $filter = (string)($body['filter'] ?? 'all');
            $query = (string)($body['query'] ?? '');

            $imap = new NmImapClient();
            $imap->connect($cfg['imapHost'], $cfg['imapPort'], $cfg['imapEnc'], $cfg['verifyPeer']);
            $imap->login($cfg['user'], $cfg['password']);
            $folderStatus = $imap->getFolderStatus($folder);
            $inboxStatus = (strcasecmp($folder, 'INBOX') === 0) ? $folderStatus : $imap->getFolderStatus('INBOX');

            $knownUidnext = isset($body['knownUidnext']) && is_numeric($body['knownUidnext']) ? (int)$body['knownUidnext'] : null;
            $knownMessages = isset($body['knownMessages']) && is_numeric($body['knownMessages']) ? (int)$body['knownMessages'] : null;
            $knownUnseen = isset($body['knownUnseen']) && is_numeric($body['knownUnseen']) ? (int)$body['knownUnseen'] : null;
            $knownInboxUnseen = isset($body['knownInboxUnseen']) && is_numeric($body['knownInboxUnseen']) ? (int)$body['knownInboxUnseen'] : null;

            $changed = $force
                || $knownUidnext === null
                || $knownUidnext !== $folderStatus['uidnext']
                || $knownMessages !== $folderStatus['messages']
                || $knownUnseen !== $folderStatus['unseen']
                || ($knownInboxUnseen !== null && $knownInboxUnseen !== $inboxStatus['unseen']);

            $payload = [
                'ok' => true,
                'changed' => $changed,
                'folder' => $folder,
                'folderStatus' => $folderStatus,
                'inboxStatus' => $inboxStatus,
            ];

            if ($changed) {
                $payload['folders'] = $imap->listFolders();
                $payload['quota'] = $imap->getQuota();
                $payload['list'] = $imap->listMessages($folder, $page, $limit, $filter, $query);
                // Re-read status after EXAMINE/listMessages for strict consistency
                $payload['folderStatus'] = $imap->getFolderStatus($folder);
                $payload['inboxStatus'] = (strcasecmp($folder, 'INBOX') === 0)
                    ? $payload['folderStatus']
                    : $imap->getFolderStatus('INBOX');
            }

            $imap->disconnect();
            nm_json_response($payload);
        }

        if ($action === 'message') {
            $folder = (string)($body['folder'] ?? 'INBOX');
            $uid = (int)($body['uid'] ?? 0);
            $markSeen = !isset($body['markSeen']) || (bool)$body['markSeen'];

            $imap = new NmImapClient();
            $imap->connect($cfg['imapHost'], $cfg['imapPort'], $cfg['imapEnc'], $cfg['verifyPeer']);
            $imap->login($cfg['user'], $cfg['password']);
            $msg = $imap->getMessage($folder, $uid, $markSeen);
            $imap->disconnect();
            unset($msg['extractedAttachment']);
            nm_json_response(['ok' => true, 'message' => $msg]);
        }

        if ($action === 'attachment') {
            $folder = (string)($body['folder'] ?? 'INBOX');
            $uid = (int)($body['uid'] ?? 0);
            $partIndex = (int)($body['partIndex'] ?? -1);
            if ($partIndex < 0) {
                throw new InvalidArgumentException('添付ファイル番号が不正です。');
            }
            $imap = new NmImapClient();
            $imap->connect($cfg['imapHost'], $cfg['imapPort'], $cfg['imapEnc'], $cfg['verifyPeer']);
            $imap->login($cfg['user'], $cfg['password']);
            $msg = $imap->getMessage($folder, $uid, false, $partIndex);
            $imap->disconnect();
            $att = $msg['extractedAttachment'] ?? null;
            if (!is_array($att)) {
                throw new RuntimeException('添付ファイルが見つかりませんでした。', 404);
            }
            $fname = (string)$att['filename'];
            $asciiFallback = preg_replace('/[^A-Za-z0-9._\-]/', '_', $fname) ?: 'attachment';
            header('Content-Type: application/octet-stream');
            header('Cache-Control: no-store, private');
            header('Content-Disposition: attachment; filename="' . $asciiFallback . '"; filename*=UTF-8\'\'' . rawurlencode($fname));
            header('Content-Length: ' . strlen((string)$att['data']));
            echo $att['data'];
            exit;
        }

        if ($action === 'flags') {
            $folder = (string)($body['folder'] ?? 'INBOX');
            $uids = is_array($body['uids'] ?? null) ? $body['uids'] : [];
            $flagAction = (string)($body['flagAction'] ?? '');
            $imap = new NmImapClient();
            $imap->connect($cfg['imapHost'], $cfg['imapPort'], $cfg['imapEnc'], $cfg['verifyPeer']);
            $imap->login($cfg['user'], $cfg['password']);
            $imap->updateFlags($folder, $uids, $flagAction);
            $imap->disconnect();
            nm_json_response(['ok' => true]);
        }

        if ($action === 'move') {
            $folder = (string)($body['folder'] ?? 'INBOX');
            $target = (string)($body['targetFolder'] ?? '');
            $uids = is_array($body['uids'] ?? null) ? $body['uids'] : [];
            if ($target === '') {
                throw new InvalidArgumentException('移動先フォルダを指定してください。');
            }
            $imap = new NmImapClient();
            $imap->connect($cfg['imapHost'], $cfg['imapPort'], $cfg['imapEnc'], $cfg['verifyPeer']);
            $imap->login($cfg['user'], $cfg['password']);
            $imap->moveMessages($folder, $uids, $target);
            $imap->disconnect();
            nm_json_response(['ok' => true]);
        }

        if ($action === 'delete') {
            $folder = (string)($body['folder'] ?? 'INBOX');
            $uids = is_array($body['uids'] ?? null) ? $body['uids'] : [];
            $permanent = !empty($body['permanent']);
            $trashFolder = isset($body['trashFolder']) ? (string)$body['trashFolder'] : null;

            $imap = new NmImapClient();
            $imap->connect($cfg['imapHost'], $cfg['imapPort'], $cfg['imapEnc'], $cfg['verifyPeer']);
            $imap->login($cfg['user'], $cfg['password']);
            if (!$permanent && ($trashFolder === null || $trashFolder === '')) {
                $folders = $imap->listFolders();
                $trashFolder = nm_find_folder_by_role($folders, 'trash');
            }
            $imap->deleteMessages($folder, $uids, $permanent, $trashFolder);
            $imap->disconnect();
            nm_json_response(['ok' => true]);
        }

        if ($action === 'send') {
            $built = NmSmtpClient::buildRawMessage([
                'fromEmail' => $cfg['user'],
                'fromName' => (string)($body['fromName'] ?? ''),
                'to' => (string)($body['to'] ?? ''),
                'cc' => (string)($body['cc'] ?? ''),
                'bcc' => (string)($body['bcc'] ?? ''),
                'subject' => (string)($body['subject'] ?? ''),
                'body' => (string)($body['body'] ?? ''),
                'inReplyTo' => (string)($body['inReplyTo'] ?? ''),
                'references' => (string)($body['references'] ?? ''),
                'attachments' => is_array($body['attachments'] ?? null) ? $body['attachments'] : [],
            ]);

            // Try primary SMTP config; if default SSL:465 fails to connect, auto-retry STARTTLS:587
            try {
                NmSmtpClient::send(
                    $cfg['smtpHost'],
                    $cfg['smtpPort'],
                    $cfg['smtpEnc'],
                    $cfg['verifyPeer'],
                    $cfg['user'],
                    $cfg['password'],
                    $built['from'],
                    $built['recipients'],
                    $built['raw']
                );
            } catch (RuntimeException $e) {
                $isDefaultSsl = ($cfg['smtpPort'] === 465 && $cfg['smtpEnc'] === 'ssl' && empty($body['smtpHostExplicit']));
                if ($isDefaultSsl && str_contains($e->getMessage(), '接続できませんでした')) {
                    NmSmtpClient::send(
                        $cfg['smtpHost'],
                        587,
                        'starttls',
                        $cfg['verifyPeer'],
                        $cfg['user'],
                        $cfg['password'],
                        $built['from'],
                        $built['recipients'],
                        $built['raw']
                    );
                } else {
                    throw $e;
                }
            }

            // Best-effort copy to Sent folder via IMAP APPEND
            $savedToSent = false;
            try {
                $imap = new NmImapClient();
                $imap->connect($cfg['imapHost'], $cfg['imapPort'], $cfg['imapEnc'], $cfg['verifyPeer']);
                $imap->login($cfg['user'], $cfg['password']);
                $sentFolder = trim((string)($body['sentFolder'] ?? ''));
                if ($sentFolder === '') {
                    $folders = $imap->listFolders();
                    $sentFolder = nm_find_folder_by_role($folders, 'sent') ?? '';
                }
                if ($sentFolder !== '') {
                    $savedToSent = $imap->appendMessage($sentFolder, $built['raw'], ['\Seen']);
                }
                $imap->disconnect();
            } catch (Throwable) {
                // SMTP already succeeded; ignore Sent append failure
            }

            nm_json_response([
                'ok' => true,
                'messageId' => $built['messageId'],
                'savedToSent' => $savedToSent,
            ]);
        }

        if ($action === 'draft') {
            $built = NmSmtpClient::buildRawMessage([
                'fromEmail' => $cfg['user'],
                'fromName' => (string)($body['fromName'] ?? ''),
                'to' => (string)($body['to'] ?? ''),
                'cc' => (string)($body['cc'] ?? ''),
                'bcc' => (string)($body['bcc'] ?? ''),
                'subject' => (string)($body['subject'] ?? ''),
                'body' => (string)($body['body'] ?? ''),
                'inReplyTo' => (string)($body['inReplyTo'] ?? ''),
                'references' => (string)($body['references'] ?? ''),
                'attachments' => is_array($body['attachments'] ?? null) ? $body['attachments'] : [],
                'allowEmptyRecipients' => true,
            ]);

            $imap = new NmImapClient();
            $imap->connect($cfg['imapHost'], $cfg['imapPort'], $cfg['imapEnc'], $cfg['verifyPeer']);
            $imap->login($cfg['user'], $cfg['password']);
            $draftsFolder = trim((string)($body['draftsFolder'] ?? ''));
            if ($draftsFolder === '') {
                $folders = $imap->listFolders();
                $draftsFolder = nm_find_folder_by_role($folders, 'drafts') ?? '';
            }
            if ($draftsFolder === '') {
                throw new RuntimeException('下書きフォルダが見つかりませんでした。', 404);
            }
            $saved = $imap->appendMessage($draftsFolder, $built['raw'], ['\Draft', '\Seen']);
            $imap->disconnect();
            if (!$saved) {
                throw new RuntimeException('下書きの保存に失敗しました。', 502);
            }
            nm_json_response(['ok' => true, 'folder' => $draftsFolder]);
        }

        if ($action === 'create_folder') {
            $name = (string)($body['name'] ?? '');
            $imap = new NmImapClient();
            $imap->connect($cfg['imapHost'], $cfg['imapPort'], $cfg['imapEnc'], $cfg['verifyPeer']);
            $imap->login($cfg['user'], $cfg['password']);
            $created = $imap->createFolder($name);
            $folders = $imap->listFolders();
            $imap->disconnect();
            nm_json_response(['ok' => true, 'created' => $created, 'folders' => $folders]);
        }

        nm_json_response(['ok' => false, 'error' => '不明なAPIアクションです。'], 404);
    } catch (InvalidArgumentException $e) {
        $code = $e->getCode();
        nm_json_response(['ok' => false, 'error' => $e->getMessage()], ($code >= 400 && $code < 600) ? $code : 400);
    } catch (RuntimeException $e) {
        $code = $e->getCode();
        nm_json_response(['ok' => false, 'error' => $e->getMessage()], ($code >= 400 && $code < 600) ? $code : 500);
    } catch (Throwable $e) {
        nm_json_response(['ok' => false, 'error' => 'サーバー内部エラーが発生しました。'], 500);
    }
}

// ============================================================================
// 9. HTML5 Document Output (Full SEO / OGP / AIO / AEO / GEO / LLMO / PWA)
// ============================================================================
$baseUrl = nm_base_url();
$safeBaseUrl = htmlspecialchars($baseUrl, ENT_QUOTES, 'UTF-8');
$canonicalUrl = $safeBaseUrl;
$ogImageUrl = htmlspecialchars($baseUrl . '?pwa=og', ENT_QUOTES, 'UTF-8');
$manifestUrl = htmlspecialchars($baseUrl . '?pwa=manifest', ENT_QUOTES, 'UTF-8');
$faviconUrl = htmlspecialchars($baseUrl . '?pwa=favicon', ENT_QUOTES, 'UTF-8');
$appleIconUrl = htmlspecialchars($baseUrl . '?pwa=icon&size=180', ENT_QUOTES, 'UTF-8');
$llmsUrl = htmlspecialchars($baseUrl . '?meta=llms', ENT_QUOTES, 'UTF-8');

header('Content-Type: text/html; charset=UTF-8');
header('X-Frame-Options: SAMEORIGIN');
header(
    "Content-Security-Policy: default-src 'self'; "
    . "script-src 'self' 'unsafe-inline'; "
    . "style-src 'self' 'unsafe-inline'; "
    . "img-src 'self' data: blob: https:; "
    . "connect-src 'self'; "
    . "frame-src 'self' data: blob:; "
    . "object-src 'none'; "
    . "base-uri 'self'; "
    . "form-action 'self'; "
    . "frame-ancestors 'self'"
);
if (isset($_GET['user']) || isset($_GET['password'])) {
    header('Cache-Control: no-store, no-cache, must-revalidate, private');
    header('Pragma: no-cache');
    header('X-Accel-Expires: 0');
} else {
    header('Cache-Control: no-cache, must-revalidate');
}

if (extension_loaded('zlib') && !ini_get('zlib.output_compression') && str_contains((string)($_SERVER['HTTP_ACCEPT_ENCODING'] ?? ''), 'gzip')) {
    @ob_start('ob_gzhandler');
}

$jsonLd = json_encode([
    '@context' => 'https://schema.org',
    '@graph' => [
        [
            '@type' => 'WebApplication',
            '@id' => $baseUrl . '#app',
            'name' => 'NeonMail',
            'alternateName' => 'NeonMail Webmail PWA',
            'url' => $baseUrl,
            'description' => '1つのPHPファイルのみでデプロイできるGmail風のモダンWebメールPWA。メールアドレスのドメインIPから逆引きPTRレコードでIMAP/SMTPサーバーを自動検出し、マルチアカウント切替・日本語文字化け対策・フルスクリーンPWA・ライト/ダークモード・キーボードショートカットに対応します。',
            'applicationCategory' => 'CommunicationApplication',
            'operatingSystem' => 'All',
            'browserRequirements' => 'Requires JavaScript, modern browser (Chrome, Safari, Firefox, Edge)',
            'inLanguage' => 'ja',
            'isAccessibleForFree' => true,
            'offers' => [
                '@type' => 'Offer',
                'price' => '0',
                'priceCurrency' => 'JPY',
            ],
            'featureList' => [
                '単一PHPファイル（index.php）デプロイ＆CORS対応',
                'ドメインIP逆引きPTRレコードによるIMAP/SMTPサーバー自動解決',
                '複数メールアカウントのブラウザ保存とワンクリック切替',
                'クエリパラメータ（?user=...&password=...）自動接続',
                'ISO-2022-JP / Shift_JIS / EUC-JP / UTF-8 完全文字化け対策',
                'フルスクリーンPWA対応・ライト/ダークモード切替',
                'Gmail互換キーボードショートカット＆タブ復帰時の自動新着確認',
            ],
            'image' => $baseUrl . '?pwa=og',
        ],
        [
            '@type' => 'FAQPage',
            '@id' => $baseUrl . '#faq',
            'mainEntity' => [
                [
                    '@type' => 'Question',
                    'name' => 'NeonMailはどのようにデプロイできますか？',
                    'acceptedAnswer' => [
                        '@type' => 'Answer',
                        'text' => 'index.phpの1ファイルのみをPHP 8.1以降（PHP 8.5対応）のサーバーにアップロードするだけで即座に利用できます。追加のPHP拡張（php-imap等）やビルド手順は不要です。',
                    ],
                ],
                [
                    '@type' => 'Question',
                    'name' => 'IMAP/SMTPサーバーを入力しなくても接続できますか？',
                    'acceptedAnswer' => [
                        '@type' => 'Answer',
                        'text' => 'はい。デフォルトではメールアドレスの@以降のドメインからIPアドレスを取得し、その逆引きPTRレコードをIMAP/SMTPサーバーとして自動解決します。必要に応じてオプション設定から任意のサーバー・ポート・暗号化方式を手動指定することも可能です。',
                    ],
                ],
                [
                    '@type' => 'Question',
                    'name' => '日本語メールの文字化けには対応していますか？',
                    'acceptedAnswer' => [
                        '@type' => 'Answer',
                        'text' => 'ISO-2022-JP-MS、Shift_JIS（CP932）、EUC-JP、UTF-8、RFC 2047分割エンコードヘッダー、RFC 2231添付ファイル名、IMAP Modified UTF-7フォルダ名まで完全対応しています。',
                    ],
                ],
                [
                    '@type' => 'Question',
                    'name' => '複数のメールアカウントを切り替えられますか？',
                    'acceptedAnswer' => [
                        '@type' => 'Answer',
                        'text' => '接続情報はブラウザのlocalStorageに保存され、ヘッダーのアカウントメニューから複数アカウントをワンクリックで切り替えられます。',
                    ],
                ],
            ],
        ],
        [
            '@type' => 'HowTo',
            '@id' => $baseUrl . '#howto',
            'name' => 'NeonMailでメールアカウントに接続する方法',
            'description' => 'メールアドレスとパスワードだけでIMAP/SMTPメールボックスへ接続する手順です。',
            'step' => [
                [
                    '@type' => 'HowToStep',
                    'position' => 1,
                    'name' => '接続ダイアログを開く',
                    'text' => '初回アクセス時に表示される接続ダイアログ、または右上のアカウントアイコンから「アカウントを追加」を開きます。',
                ],
                [
                    '@type' => 'HowToStep',
                    'position' => 2,
                    'name' => 'メールアドレスとパスワードを入力する',
                    'text' => 'メールアドレスとパスワードを入力します。IMAP/SMTPサーバーはドメインのIP逆引きPTRレコードから自動解決されます（詳細オプションで手動指定も可能）。',
                ],
                [
                    '@type' => 'HowToStep',
                    'position' => 3,
                    'name' => '接続してメールを送受信する',
                    'text' => '「接続して保存」をクリックするとアカウントがブラウザに保存され、受信トレイの閲覧・検索・作成・返信・転送が行えます。',
                ],
            ],
        ],
        [
            '@type' => 'BreadcrumbList',
            'itemListElement' => [
                [
                    '@type' => 'ListItem',
                    'position' => 1,
                    'name' => 'NeonMail',
                    'item' => $baseUrl,
                ],
            ],
        ],
    ],
], JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
?>
<!DOCTYPE html>
<html lang="ja" data-theme="light">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0, viewport-fit=cover">
<title>NeonMail — モダンWebメール（単一PHPファイル・フルスクリーンPWA対応）</title>
<meta name="description" content="1つのPHPファイルだけでデプロイできるGmail風のモダンWebメールPWA。ドメインIPの逆引きPTRレコードによるIMAP/SMTP自動検出、複数アカウント切替、日本語メール完全文字化け対策、ライト/ダークモード、キーボードショートカットに対応。">
<meta name="keywords" content="Webメール,IMAP,SMTP,Gmail風,単一PHP,PWA,PTRレコード,文字化け対策,マルチアカウント,NeonMail">
<meta name="author" content="NeonMail">
<meta name="robots" content="index, follow, max-image-preview:large, max-snippet:-1">
<meta name="application-name" content="NeonMail">
<meta name="theme-color" content="#f6f8fc" id="meta-theme-color">
<meta name="color-scheme" content="light dark">
<meta name="mobile-web-app-capable" content="yes">
<meta name="apple-mobile-web-app-capable" content="yes">
<meta name="apple-mobile-web-app-status-bar-style" content="default">
<meta name="apple-mobile-web-app-title" content="NeonMail">
<link rel="canonical" href="<?= $canonicalUrl ?>">
<link rel="manifest" href="<?= $manifestUrl ?>">
<link rel="icon" type="image/svg+xml" href="<?= $faviconUrl ?>">
<link rel="icon" type="image/png" sizes="192x192" href="<?= $safeBaseUrl ?>?pwa=icon&amp;size=192">
<link rel="apple-touch-icon" sizes="180x180" href="<?= $appleIconUrl ?>">
<link rel="alternate" type="text/plain" href="<?= $llmsUrl ?>" title="LLMs.txt — NeonMail AI Documentation">
<link rel="ai-catalog" type="application/ai-catalog+json" href="<?= $safeBaseUrl ?>?meta=ard" title="NeonMail ARD AI Catalog">
<!-- OGP & Twitter Cards -->
<meta property="og:type" content="website">
<meta property="og:site_name" content="NeonMail">
<meta property="og:locale" content="ja_JP">
<meta property="og:title" content="NeonMail — 1ファイルPHPで動くGmail風モダンWebメールPWA">
<meta property="og:description" content="PTRレコード自動解決・マルチアカウント切替・日本語文字化け完全対策・フルスクリーンPWA対応のモダンWebメールクライアント。">
<meta property="og:url" content="<?= $canonicalUrl ?>">
<meta property="og:image" content="<?= $ogImageUrl ?>">
<meta property="og:image:width" content="1200">
<meta property="og:image:height" content="630">
<meta property="og:image:alt" content="NeonMail モダンWebメールクライアントのプレビュー画面">
<meta name="twitter:card" content="summary_large_image">
<meta name="twitter:title" content="NeonMail — Gmail風モダンWebメールPWA">
<meta name="twitter:description" content="単一PHPファイルで即デプロイ。PTR自動検出・複数アカウント・日本語文字化け対策・キーボードショートカット対応。">
<meta name="twitter:image" content="<?= $ogImageUrl ?>">
<!-- Structured Data for SEO / AIO / AEO / GEO / LLMO -->
<script type="application/ld+json"><?= $jsonLd ?></script>
<!-- FOUC-free theme initialization -->
<script>
(function(){
  try {
    var pref = localStorage.getItem('neonmail_theme') || 'system';
    var dark = pref === 'dark' || (pref === 'system' && window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches);
    document.documentElement.setAttribute('data-theme', dark ? 'dark' : 'light');
    var mt = document.getElementById('meta-theme-color');
    if (mt) mt.setAttribute('content', dark ? '#111318' : '#f6f8fc');
  } catch (e) {}
})();
</script>
<style>
:root {
  --font-sans: "Inter", "Hiragino Sans", "Hiragino Kaku Gothic ProN", "BIZ UDPGothic", "Noto Sans JP", "Yu Gothic UI", system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
  --font-mono: ui-monospace, "SFMono-Regular", Menlo, Monaco, Consolas, monospace;

  /* Light palette (Material 3 / Gmail-inspired high-contrast neutral tokens) */
  --bg-shell: #f6f8fc;
  --bg-surface: #ffffff;
  --bg-surface-alt: #f2f5fa;
  --bg-elevated: #ffffff;
  --bg-hover: #eaf0f9;
  --bg-active: #d3e3fd;
  --bg-unread: #ffffff;
  --bg-read: #f3f6fc;
  --bg-input: #eaf1fb;
  --bg-input-focus: #ffffff;
  --bg-compose: #c2e7ff;
  --bg-compose-hover: #b3dffc;
  --ink-compose: #001d35;

  --ink-primary: #1f1f1f;
  --ink-secondary: #444746;
  --ink-muted: #5b5f66;
  --ink-on-accent: #ffffff;

  --accent: #0b57d0;
  --accent-hover: #0842a0;
  --accent-soft: #d3e3fd;
  --accent-ink: #041e49;
  --danger: #b3261e;
  --danger-soft: #fce8e6;
  --success: #146c2e;
  --success-soft: #e6f4ea;
  --star: #b87300;
  --star-active: #d98200;

  --border: #dde3ea;
  --border-strong: #c4cdd8;
  --shadow-sm: 0 1px 2px rgba(15, 23, 42, 0.06);
  --shadow-md: 0 4px 16px rgba(15, 23, 42, 0.12);
  --shadow-lg: 0 12px 32px rgba(15, 23, 42, 0.18);
  --radius-sm: 8px;
  --radius-md: 12px;
  --radius-lg: 16px;
  --radius-pill: 9999px;

  --header-h: 60px;
  --sidebar-w: 256px;
  --safe-top: env(safe-area-inset-top, 0px);
  --safe-bottom: env(safe-area-inset-bottom, 0px);
  --safe-left: env(safe-area-inset-left, 0px);
  --safe-right: env(safe-area-inset-right, 0px);
}

html[data-theme="light"] { color-scheme: light; }
html[data-theme="dark"] {
  color-scheme: dark;
  --bg-shell: #111318;
  --bg-surface: #181b21;
  --bg-surface-alt: #1f242d;
  --bg-elevated: #222731;
  --bg-hover: #262c37;
  --bg-active: #1b365d;
  --bg-unread: #1d222b;
  --bg-read: #15181e;
  --bg-input: #232833;
  --bg-input-focus: #2a303d;
  --bg-compose: #004a77;
  --bg-compose-hover: #005b92;
  --ink-compose: #d3e3fd;

  --ink-primary: #eceef2;
  --ink-secondary: #b6bdc9;
  --ink-muted: #98a1b0;
  --ink-on-accent: #081c36;

  --accent: #8ab4f8;
  --accent-hover: #a8c7fa;
  --accent-soft: #1b365d;
  --accent-ink: #d3e3fd;
  --danger: #f28b82;
  --danger-soft: #3c1f1e;
  --success: #81c995;
  --success-soft: #1a3324;
  --star: #f5b400;
  --star-active: #fbbc04;

  --border: #2c323e;
  --border-strong: #3d4554;
  --shadow-sm: 0 1px 2px rgba(0, 0, 0, 0.35);
  --shadow-md: 0 6px 20px rgba(0, 0, 0, 0.48);
  --shadow-lg: 0 16px 40px rgba(0, 0, 0, 0.62);
}

*, *::before, *::after { box-sizing: border-box; }
[hidden] { display: none !important; }
html, body {
  margin: 0;
  padding: 0;
  height: 100%;
  width: 100%;
  font-family: var(--font-sans);
  font-size: 14px;
  line-height: 1.5;
  color: var(--ink-primary);
  background: var(--bg-shell);
  -webkit-font-smoothing: antialiased;
  overflow: hidden;
}

button, input, select, textarea {
  font: inherit;
  color: inherit;
}

button {
  cursor: pointer;
  background: none;
  border: none;
}

:focus-visible {
  outline: 2px solid var(--accent);
  outline-offset: 2px;
}

.sr-only {
  position: absolute;
  width: 1px;
  height: 1px;
  padding: 0;
  margin: -1px;
  overflow: hidden;
  clip: rect(0, 0, 0, 0);
  white-space: nowrap;
  border: 0;
}

.skip-link {
  position: fixed;
  top: -100px;
  left: 16px;
  z-index: 9999;
  background: var(--accent);
  color: var(--ink-on-accent);
  padding: 10px 16px;
  border-radius: var(--radius-sm);
  font-weight: 600;
  text-decoration: none;
}
.skip-link:focus { top: 12px; }

/* App Shell */
.app-shell {
  display: flex;
  flex-direction: column;
  height: 100dvh;
  width: 100%;
  padding-top: var(--safe-top);
  padding-left: var(--safe-left);
  padding-right: var(--safe-right);
  background: var(--bg-shell);
}

/* Header */
.topbar {
  height: var(--header-h);
  min-height: var(--header-h);
  width: 100%;
  max-width: 100%;
  display: flex;
  align-items: center;
  gap: 8px;
  padding: 0 12px;
  background: var(--bg-shell);
  z-index: 30;
  overflow: hidden;
}

.brand-group {
  display: flex;
  align-items: center;
  gap: 6px;
  min-width: 180px;
  flex-shrink: 0;
}

.brand-link {
  display: inline-flex;
  align-items: center;
  gap: 9px;
  text-decoration: none;
  color: var(--ink-primary);
  padding: 4px 6px;
  border-radius: var(--radius-sm);
}

.brand-mark {
  width: 30px;
  height: 30px;
  border-radius: 8px;
  background: var(--accent);
  color: var(--ink-on-accent);
  display: grid;
  place-items: center;
  flex-shrink: 0;
}

.brand-title {
  margin: 0;
  font-size: 1.15rem;
  font-weight: 700;
  letter-spacing: -0.02em;
  line-height: 1;
}

.icon-btn {
  width: 40px;
  height: 40px;
  border-radius: var(--radius-pill);
  display: inline-flex;
  align-items: center;
  justify-content: center;
  color: var(--ink-secondary);
  flex-shrink: 0;
  transition: background-color 0.14s ease, color 0.14s ease;
}
.icon-btn:hover { background: var(--bg-hover); color: var(--ink-primary); }
.icon-btn[aria-pressed="true"] { background: var(--accent-soft); color: var(--accent-ink); }
.icon-btn svg { width: 20px; height: 20px; display: block; }

/* Search Bar */
.search-wrap {
  flex: 1 1 0%;
  min-width: 0;
  max-width: 720px;
  position: relative;
  display: flex;
  align-items: center;
  background: var(--bg-input);
  border-radius: var(--radius-pill);
  border: 1px solid transparent;
  transition: background-color 0.16s ease, box-shadow 0.16s ease, border-color 0.16s ease;
  height: 44px;
  padding: 0 6px 0 10px;
}
.search-wrap:focus-within {
  background: var(--bg-input-focus);
  border-color: var(--border-strong);
  box-shadow: var(--shadow-sm);
}
.search-input {
  flex: 1;
  min-width: 0;
  height: 100%;
  border: none;
  background: transparent;
  padding: 0 8px;
  font-size: 0.95rem;
  outline: none;
}
.search-input::placeholder { color: var(--ink-muted); }

.topbar-actions {
  margin-left: auto;
  display: flex;
  align-items: center;
  gap: 4px;
  flex-shrink: 0;
}

.sync-dot {
  width: 8px;
  height: 8px;
  border-radius: 50%;
  background: var(--success);
  display: inline-block;
  margin-right: 4px;
}
.sync-dot.syncing {
  background: var(--accent);
  animation: pulse 1s infinite ease-in-out;
}
@keyframes pulse {
  0%, 100% { opacity: 1; transform: scale(1); }
  50% { opacity: 0.4; transform: scale(0.75); }
}

.account-trigger {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  padding: 4px 10px 4px 4px;
  border-radius: var(--radius-pill);
  border: 1px solid var(--border);
  background: var(--bg-surface);
  max-width: 240px;
  height: 40px;
  transition: background-color 0.14s ease, border-color 0.14s ease;
}
.account-trigger:hover { background: var(--bg-hover); border-color: var(--border-strong); }

.avatar {
  width: 30px;
  height: 30px;
  border-radius: 50%;
  display: grid;
  place-items: center;
  font-weight: 700;
  font-size: 0.85rem;
  color: #ffffff;
  flex-shrink: 0;
  user-select: none;
}
.account-trigger-email {
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
  font-size: 0.84rem;
  font-weight: 500;
  color: var(--ink-primary);
}

/* Workspace Body */
.workspace {
  flex: 1;
  min-height: 0;
  display: flex;
  gap: 0;
  padding: 0 12px 12px 0;
  position: relative;
}

/* Sidebar */
.sidebar {
  width: var(--sidebar-w);
  flex-shrink: 0;
  display: flex;
  flex-direction: column;
  padding: 6px 10px 10px 12px;
  overflow-y: auto;
  background: var(--bg-shell);
  transition: width 0.2s ease, transform 0.2s ease, padding 0.2s ease;
}
.app-shell.sidebar-collapsed .sidebar {
  width: 0;
  padding-left: 0;
  padding-right: 0;
  overflow: hidden;
}

.compose-btn {
  display: inline-flex;
  align-items: center;
  gap: 12px;
  padding: 0 22px 0 16px;
  height: 52px;
  border-radius: var(--radius-lg);
  background: var(--bg-compose);
  color: var(--ink-compose);
  font-weight: 600;
  font-size: 0.94rem;
  box-shadow: var(--shadow-sm);
  margin-bottom: 14px;
  align-self: flex-start;
  transition: background-color 0.14s ease, box-shadow 0.14s ease, transform 0.1s ease;
}
.compose-btn:hover { background: var(--bg-compose-hover); box-shadow: var(--shadow-md); }
.compose-btn:active { transform: translateY(1px); }
.compose-btn svg { width: 20px; height: 20px; }

.nav-section-title {
  display: flex;
  align-items: center;
  justify-content: space-between;
  font-size: 0.76rem;
  font-weight: 700;
  text-transform: uppercase;
  letter-spacing: 0.04em;
  color: var(--ink-muted);
  padding: 12px 12px 4px;
}

.folder-list {
  list-style: none;
  margin: 0;
  padding: 0;
  display: flex;
  flex-direction: column;
  gap: 2px;
}

.folder-btn {
  width: 100%;
  display: flex;
  align-items: center;
  gap: 12px;
  padding: 0 12px 0 14px;
  height: 36px;
  border-radius: var(--radius-pill);
  color: var(--ink-secondary);
  font-size: 0.9rem;
  font-weight: 500;
  text-align: left;
  transition: background-color 0.12s ease, color 0.12s ease;
}
.folder-btn:hover { background: var(--bg-hover); color: var(--ink-primary); }
.folder-btn[aria-current="page"] {
  background: var(--bg-active);
  color: var(--accent-ink);
  font-weight: 700;
}
.folder-btn svg { width: 18px; height: 18px; flex-shrink: 0; }
.folder-label {
  flex: 1;
  min-width: 0;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
.folder-badge {
  font-size: 0.78rem;
  font-weight: 700;
  padding: 0 6px;
  border-radius: var(--radius-pill);
}

.quota-box {
  margin-top: auto;
  padding: 14px 12px 4px;
  font-size: 0.78rem;
  color: var(--ink-muted);
}
.quota-bar {
  height: 5px;
  border-radius: var(--radius-pill);
  background: var(--border);
  overflow: hidden;
  margin: 6px 0 4px;
}
.quota-fill {
  height: 100%;
  background: var(--accent);
  border-radius: var(--radius-pill);
  width: 0%;
  transition: width 0.3s ease;
}

.sidebar-backdrop {
  display: none;
  position: fixed;
  inset: 0;
  background: rgba(0, 0, 0, 0.45);
  z-index: 39;
}

/* Main Mail Card Container */
.main-pane {
  flex: 1;
  min-width: 0;
  display: flex;
  background: var(--bg-surface);
  border-radius: var(--radius-lg);
  border: 1px solid var(--border);
  overflow: hidden;
  box-shadow: var(--shadow-sm);
}

/* List Pane */
.list-pane {
  flex: 1;
  min-width: 0;
  display: flex;
  flex-direction: column;
  background: var(--bg-surface);
}
.main-pane.split-mode.has-open-message .list-pane {
  flex: 0 0 410px;
  border-right: 1px solid var(--border);
}
.main-pane:not(.split-mode).has-open-message .list-pane {
  display: none;
}

/* Toolbar */
.list-toolbar {
  display: flex;
  align-items: center;
  gap: 4px;
  padding: 6px 12px;
  min-height: 48px;
  border-bottom: 1px solid var(--border);
  flex-wrap: wrap;
}
.toolbar-group {
  display: flex;
  align-items: center;
  gap: 2px;
}
.toolbar-spacer { flex: 1; }
.pagination-info {
  font-size: 0.82rem;
  color: var(--ink-muted);
  margin: 0 4px;
  white-space: nowrap;
}

.filter-strip {
  display: flex;
  align-items: center;
  gap: 6px;
  padding: 6px 14px;
  border-bottom: 1px solid var(--border);
  overflow-x: auto;
  scrollbar-width: none;
}
.filter-strip::-webkit-scrollbar { display: none; }

.chip-btn {
  padding: 5px 12px;
  border-radius: var(--radius-pill);
  border: 1px solid var(--border);
  font-size: 0.82rem;
  font-weight: 500;
  color: var(--ink-secondary);
  background: var(--bg-surface);
  white-space: nowrap;
  min-height: 30px;
  transition: background-color 0.12s ease, border-color 0.12s ease, color 0.12s ease;
}
.chip-btn:hover { background: var(--bg-hover); }
.chip-btn[aria-pressed="true"] {
  background: var(--accent-soft);
  border-color: var(--accent);
  color: var(--accent-ink);
  font-weight: 600;
}

.mail-list-scroll {
  flex: 1;
  overflow-y: auto;
  min-height: 0;
}

.mail-row {
  display: grid;
  grid-template-columns: 34px 32px 190px minmax(0, 1fr) auto;
  align-items: center;
  gap: 8px;
  padding: 0 14px 0 10px;
  min-height: 46px;
  border-bottom: 1px solid var(--border);
  background: var(--bg-read);
  color: var(--ink-primary);
  cursor: pointer;
  position: relative;
  transition: background-color 0.1s ease;
}
.mail-row.unread {
  background: var(--bg-unread);
}
.mail-row.unread .mail-sender,
.mail-row.unread .mail-subject,
.mail-row.unread .mail-date {
  font-weight: 700;
  color: var(--ink-primary);
}
.mail-row:hover { background: var(--bg-hover); }
.mail-row.selected { background: var(--bg-active); }
.mail-row.focused { box-shadow: inset 3px 0 0 var(--accent); }
.mail-row.active-open { background: var(--accent-soft); }

.row-check-wrap, .row-star-btn {
  width: 32px;
  height: 32px;
  display: grid;
  place-items: center;
  border-radius: 50%;
}
.row-check-wrap:hover, .row-star-btn:hover { background: rgba(127, 127, 127, 0.14); }
.row-check {
  width: 16px;
  height: 16px;
  accent-color: var(--accent);
  cursor: pointer;
}
.row-star-btn { color: var(--ink-muted); }
.row-star-btn.starred { color: var(--star-active); }
.row-star-btn svg { width: 18px; height: 18px; }

.mail-sender {
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
  font-size: 0.9rem;
  color: var(--ink-primary);
}
.mail-main-cell {
  min-width: 0;
  display: flex;
  align-items: center;
  gap: 6px;
  overflow: hidden;
}
.mail-subject {
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
  font-size: 0.9rem;
}
.mail-att-icon {
  color: var(--ink-muted);
  flex-shrink: 0;
  display: inline-flex;
}
.mail-att-icon svg { width: 15px; height: 15px; }
.mail-meta-right {
  display: flex;
  align-items: center;
  gap: 6px;
  flex-shrink: 0;
}
.mail-date {
  font-size: 0.78rem;
  color: var(--ink-muted);
  white-space: nowrap;
}
.row-quick-actions {
  display: none;
  align-items: center;
  gap: 2px;
}
.mail-row:hover .row-quick-actions,
.mail-row:focus-within .row-quick-actions { display: inline-flex; }
.mail-row:hover .mail-date { display: none; }

/* Compact Split-List Layout */
.main-pane.split-mode.has-open-message .mail-row {
  grid-template-columns: 30px 30px minmax(0, 1fr) auto;
  grid-template-rows: auto auto;
  padding: 10px 12px 10px 8px;
  gap: 2px 6px;
}
.main-pane.split-mode.has-open-message .mail-sender { grid-column: 3; grid-row: 1; }
.main-pane.split-mode.has-open-message .mail-meta-right { grid-column: 4; grid-row: 1; }
.main-pane.split-mode.has-open-message .mail-main-cell { grid-column: 3 / 5; grid-row: 2; }
.main-pane.split-mode.has-open-message .mail-row:hover .mail-date { display: inline; }
.main-pane.split-mode.has-open-message .mail-row:hover .row-quick-actions { display: none; }

/* Reader Pane */
.reader-pane {
  flex: 1;
  min-width: 0;
  display: none;
  flex-direction: column;
  background: var(--bg-surface);
}
.main-pane.has-open-message .reader-pane { display: flex; }

.reader-toolbar {
  display: flex;
  align-items: center;
  gap: 4px;
  padding: 6px 12px;
  min-height: 48px;
  border-bottom: 1px solid var(--border);
  flex-wrap: wrap;
}
.reader-scroll {
  flex: 1;
  overflow-y: auto;
  padding: 20px 24px 36px;
  min-height: 0;
}
.reader-subject-row {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 12px;
  margin-bottom: 16px;
}
.reader-subject {
  margin: 0;
  font-size: 1.35rem;
  font-weight: 600;
  line-height: 1.35;
  word-break: break-word;
}
.reader-header-card {
  display: flex;
  align-items: flex-start;
  gap: 12px;
  padding-bottom: 16px;
  border-bottom: 1px solid var(--border);
  margin-bottom: 16px;
}
.reader-sender-info { flex: 1; min-width: 0; }
.reader-sender-line {
  display: flex;
  flex-wrap: wrap;
  align-items: baseline;
  gap: 6px;
}
.reader-sender-name { font-weight: 700; font-size: 0.95rem; }
.reader-sender-email { color: var(--ink-muted); font-size: 0.84rem; word-break: break-all; }
.reader-date {
  color: var(--ink-muted);
  font-size: 0.82rem;
  margin-left: auto;
  white-space: nowrap;
}
.reader-recipients {
  font-size: 0.82rem;
  color: var(--ink-secondary);
  margin-top: 3px;
  word-break: break-word;
}

.remote-img-banner {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  flex-wrap: wrap;
  padding: 10px 14px;
  margin-bottom: 14px;
  border-radius: var(--radius-sm);
  background: var(--bg-surface-alt);
  border: 1px solid var(--border);
  font-size: 0.84rem;
  color: var(--ink-secondary);
}

.mail-body-text {
  white-space: pre-wrap;
  word-break: break-word;
  font-size: 0.95rem;
  line-height: 1.72;
  color: var(--ink-primary);
  margin: 0;
  font-family: var(--font-sans);
}
.mail-body-text a {
  color: var(--accent);
  text-decoration: underline;
  text-underline-offset: 2px;
  word-break: break-all;
}
.mail-body-text a:hover { color: var(--accent-hover); }
.mail-body-frame {
  width: 100%;
  min-height: 280px;
  border: 1px solid var(--border);
  border-radius: var(--radius-sm);
  background: #ffffff;
  display: block;
}

.attachments-section {
  margin-top: 22px;
  padding-top: 16px;
  border-top: 1px solid var(--border);
}
.attachments-title {
  font-size: 0.84rem;
  font-weight: 700;
  color: var(--ink-secondary);
  margin: 0 0 10px;
}
.attachments-grid {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
}
.att-chip {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  padding: 8px 12px;
  border-radius: var(--radius-sm);
  border: 1px solid var(--border);
  background: var(--bg-surface-alt);
  color: var(--ink-primary);
  font-size: 0.84rem;
  max-width: 100%;
  transition: background-color 0.12s ease, border-color 0.12s ease;
}
.att-chip:hover { background: var(--bg-hover); border-color: var(--border-strong); }
.att-name { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; max-width: 240px; font-weight: 500; }
.att-size { color: var(--ink-muted); font-size: 0.78rem; flex-shrink: 0; }

.reader-reply-bar {
  display: flex;
  flex-wrap: wrap;
  gap: 10px;
  margin-top: 24px;
  padding-top: 16px;
  border-top: 1px solid var(--border);
}

.raw-headers-box {
  margin-top: 16px;
  padding: 12px;
  border-radius: var(--radius-sm);
  background: var(--bg-surface-alt);
  border: 1px solid var(--border);
  font-family: var(--font-mono);
  font-size: 0.78rem;
  white-space: pre-wrap;
  word-break: break-all;
  max-height: 280px;
  overflow: auto;
}

/* Buttons */
.btn {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  gap: 8px;
  padding: 0 18px;
  height: 40px;
  border-radius: var(--radius-pill);
  font-weight: 600;
  font-size: 0.88rem;
  border: 1px solid var(--border-strong);
  background: var(--bg-surface);
  color: var(--ink-primary);
  transition: background-color 0.14s ease, border-color 0.14s ease;
}
.btn:hover { background: var(--bg-hover); }
.btn:disabled { opacity: 0.55; cursor: not-allowed; }
.btn-primary {
  background: var(--accent);
  border-color: var(--accent);
  color: var(--ink-on-accent);
}
.btn-primary:hover { background: var(--accent-hover); border-color: var(--accent-hover); }
.btn-danger {
  background: var(--danger-soft);
  border-color: transparent;
  color: var(--danger);
}
.btn-sm { height: 34px; padding: 0 14px; font-size: 0.82rem; }

/* Empty / Welcome / Loading States */
.empty-state {
  display: flex;
  flex-direction: column;
  align-items: center;
  justify-content: center;
  text-align: center;
  padding: 48px 24px;
  color: var(--ink-secondary);
  gap: 12px;
  margin: auto;
  max-width: 460px;
}
.empty-icon {
  width: 56px;
  height: 56px;
  border-radius: 16px;
  background: var(--bg-surface-alt);
  color: var(--accent);
  display: grid;
  place-items: center;
}
.empty-state h2 { margin: 0; font-size: 1.15rem; color: var(--ink-primary); }
.empty-state p { margin: 0; font-size: 0.9rem; color: var(--ink-muted); }

.spinner {
  width: 24px;
  height: 24px;
  border: 3px solid var(--border);
  border-top-color: var(--accent);
  border-radius: 50%;
  animation: spin 0.7s linear infinite;
}
@keyframes spin { to { transform: rotate(360deg); } }

/* Popover (Account Switcher & Move Menu) */
.popover {
  position: fixed;
  top: calc(var(--header-h) + var(--safe-top) + 4px);
  right: 12px;
  width: min(360px, calc(100vw - 24px));
  background: var(--bg-elevated);
  border: 1px solid var(--border);
  border-radius: var(--radius-lg);
  box-shadow: var(--shadow-lg);
  z-index: 60;
  padding: 14px;
  display: none;
  flex-direction: column;
  gap: 10px;
}
.popover.open { display: flex; }

.acct-card {
  display: flex;
  align-items: center;
  gap: 12px;
  padding: 10px;
  border-radius: var(--radius-md);
  background: var(--bg-surface-alt);
}
.acct-meta { flex: 1; min-width: 0; }
.acct-name { font-weight: 700; font-size: 0.92rem; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.acct-email { font-size: 0.82rem; color: var(--ink-secondary); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.acct-server { font-size: 0.75rem; color: var(--ink-muted); font-family: var(--font-mono); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }

.acct-list {
  display: flex;
  flex-direction: column;
  gap: 4px;
  max-height: 220px;
  overflow-y: auto;
}
.acct-item-row {
  display: flex;
  align-items: center;
  gap: 4px;
  border-radius: var(--radius-sm);
}
.acct-item-row.active { background: var(--accent-soft); }
.acct-item-row:hover { background: var(--bg-hover); }
.acct-item-row.active:hover { background: var(--accent-soft); }
.acct-item {
  display: flex;
  align-items: center;
  gap: 10px;
  padding: 8px 10px;
  border-radius: var(--radius-sm);
  flex: 1;
  min-width: 0;
  text-align: left;
  transition: background-color 0.12s ease;
}
.acct-item:hover { background: transparent; }
.acct-item.active { background: transparent; }
.acct-kbd {
  font-size: 0.72rem;
  padding: 1px 6px;
  line-height: 1.4;
  flex-shrink: 0;
}

.copy-email-btn {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  width: 28px;
  height: 28px;
  border-radius: var(--radius-pill);
  color: var(--ink-muted);
  flex-shrink: 0;
  vertical-align: middle;
  transition: background-color 0.12s ease, color 0.12s ease;
}
.copy-email-btn:hover { background: var(--bg-hover); color: var(--ink-primary); }
.copy-email-btn.copied { color: var(--success); background: var(--success-soft); }
.copy-email-btn svg { width: 15px; height: 15px; display: block; }

.addr-item {
  display: inline-flex;
  align-items: center;
  gap: 2px;
  max-width: 100%;
}
.addr-item .copy-email-btn {
  width: 24px;
  height: 24px;
}
.addr-item .copy-email-btn svg {
  width: 14px;
  height: 14px;
}

/* Modals */
.modal-backdrop {
  position: fixed;
  inset: 0;
  background: rgba(10, 15, 25, 0.54);
  z-index: 80;
  display: none;
  align-items: center;
  justify-content: center;
  padding: 16px;
}
.modal-backdrop.open { display: flex; }

.modal-card {
  width: min(520px, 100%);
  max-height: calc(100dvh - 32px);
  background: var(--bg-elevated);
  border: 1px solid var(--border);
  border-radius: var(--radius-lg);
  box-shadow: var(--shadow-lg);
  display: flex;
  flex-direction: column;
  overflow: hidden;
}
.modal-header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  padding: 16px 20px;
  border-bottom: 1px solid var(--border);
}
.modal-header h2 { margin: 0; font-size: 1.08rem; font-weight: 700; }
.modal-body {
  padding: 18px 20px;
  overflow-y: auto;
  display: flex;
  flex-direction: column;
  gap: 14px;
}
.modal-footer {
  display: flex;
  align-items: center;
  justify-content: flex-end;
  gap: 10px;
  padding: 14px 20px;
  border-top: 1px solid var(--border);
  background: var(--bg-surface-alt);
}

.field { display: flex; flex-direction: column; gap: 5px; }
.field label { font-size: 0.84rem; font-weight: 600; color: var(--ink-secondary); }
.input-control {
  width: 100%;
  min-height: 42px;
  padding: 9px 12px;
  border-radius: var(--radius-sm);
  border: 1px solid var(--border-strong);
  background: var(--bg-surface);
  color: var(--ink-primary);
  font-size: 0.92rem;
}
.input-control:focus { border-color: var(--accent); outline: none; box-shadow: 0 0 0 3px var(--accent-soft); }

.password-wrap {
  position: relative;
  display: flex;
  align-items: center;
}
.password-wrap .input-control { padding-right: 46px; }
.password-toggle {
  position: absolute;
  right: 4px;
  width: 36px;
  height: 36px;
  border-radius: 50%;
  display: grid;
  place-items: center;
  color: var(--ink-secondary);
}
.password-toggle:hover { background: var(--bg-hover); }

.field-grid-2 { display: grid; grid-template-columns: 1fr 1fr; gap: 10px; }
.field-grid-3 { display: grid; grid-template-columns: 2fr 1fr 1fr; gap: 10px; }

.ptr-hint {
  font-size: 0.8rem;
  color: var(--ink-secondary);
  background: var(--bg-surface-alt);
  border: 1px solid var(--border);
  border-radius: var(--radius-sm);
  padding: 8px 12px;
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  flex-wrap: wrap;
}
.ptr-hint code { font-family: var(--font-mono); font-size: 0.78rem; color: var(--accent); }

.alert-box {
  padding: 10px 12px;
  border-radius: var(--radius-sm);
  font-size: 0.86rem;
  line-height: 1.45;
  display: none;
}
.alert-box.show { display: block; }
.alert-error { background: var(--danger-soft); color: var(--danger); border: 1px solid var(--danger); }
.alert-info { background: var(--accent-soft); color: var(--accent-ink); }

details.advanced-box {
  border: 1px solid var(--border);
  border-radius: var(--radius-sm);
  padding: 10px 12px;
  background: var(--bg-surface-alt);
}
details.advanced-box summary {
  cursor: pointer;
  font-weight: 600;
  font-size: 0.86rem;
  color: var(--ink-primary);
  list-style: none;
  display: flex;
  align-items: center;
  justify-content: space-between;
}
details.advanced-box[open] summary { margin-bottom: 12px; }

/* Floating Composer (Gmail-style bottom-right on PC, full-screen on mobile) */
.compose-panel {
  position: fixed;
  right: 24px;
  bottom: 0;
  width: min(580px, calc(100vw - 32px));
  height: min(600px, calc(100dvh - 48px));
  background: var(--bg-elevated);
  border: 1px solid var(--border-strong);
  border-bottom: none;
  border-radius: 14px 14px 0 0;
  box-shadow: var(--shadow-lg);
  z-index: 75;
  display: none;
  flex-direction: column;
  overflow: hidden;
}
.compose-panel.open { display: flex; }
.compose-panel.maximized {
  inset: 24px;
  width: auto;
  height: auto;
  border-radius: var(--radius-lg);
  border-bottom: 1px solid var(--border-strong);
}
.compose-panel.minimized { height: 46px; }
.compose-panel.minimized .compose-form { display: none; }

.compose-header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  padding: 6px 10px 6px 16px;
  background: var(--bg-surface-alt);
  border-bottom: 1px solid var(--border);
  min-height: 46px;
}
.compose-header h2 { margin: 0; font-size: 0.92rem; font-weight: 700; }
.compose-form {
  flex: 1;
  display: flex;
  flex-direction: column;
  min-height: 0;
}
.compose-row {
  display: flex;
  align-items: center;
  gap: 8px;
  padding: 4px 14px;
  border-bottom: 1px solid var(--border);
  min-height: 40px;
}
.compose-row label {
  font-size: 0.82rem;
  color: var(--ink-muted);
  min-width: 44px;
  font-weight: 600;
}
.compose-row input {
  flex: 1;
  min-width: 0;
  border: none;
  background: transparent;
  padding: 6px 2px;
  outline: none;
  font-size: 0.9rem;
}
.compose-textarea {
  flex: 1;
  min-height: 140px;
  border: none;
  background: transparent;
  padding: 14px 16px;
  resize: none;
  outline: none;
  font-size: 0.94rem;
  line-height: 1.65;
}
.compose-attachments {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
  padding: 0 14px 8px;
}
.compose-footer {
  display: flex;
  align-items: center;
  gap: 8px;
  padding: 10px 14px;
  border-top: 1px solid var(--border);
  background: var(--bg-surface-alt);
}

/* Shortcuts Table */
.kbd-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(210px, 1fr));
  gap: 8px 16px;
}
.kbd-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  padding: 5px 0;
  border-bottom: 1px solid var(--border);
  font-size: 0.85rem;
}
kbd {
  display: inline-block;
  padding: 2px 7px;
  font-family: var(--font-mono);
  font-size: 0.78rem;
  background: var(--bg-surface-alt);
  border: 1px solid var(--border-strong);
  border-radius: 5px;
  color: var(--ink-primary);
}

/* Toast Notifications */
.toast-region {
  position: fixed;
  left: 50%;
  transform: translateX(-50%);
  bottom: calc(20px + var(--safe-bottom));
  z-index: 95;
  display: flex;
  flex-direction: column;
  align-items: center;
  gap: 8px;
  pointer-events: none;
}
.toast {
  background: #20242c;
  color: #f4f6fa;
  padding: 11px 16px;
  border-radius: var(--radius-sm);
  box-shadow: var(--shadow-md);
  font-size: 0.88rem;
  pointer-events: none;
  max-width: min(400px, calc(100vw - 40px));
}
html[data-theme="dark"] .toast {
  background: #e8eaed;
  color: #111318;
}

/* Mobile Floating Compose FAB */
.mobile-fab {
  display: none;
  position: fixed;
  right: 18px;
  bottom: calc(18px + var(--safe-bottom));
  height: 54px;
  padding: 0 20px;
  border-radius: 16px;
  background: var(--bg-compose);
  color: var(--ink-compose);
  font-weight: 700;
  gap: 10px;
  align-items: center;
  box-shadow: var(--shadow-lg);
  z-index: 35;
}

/* Tablet Breakpoint (<= 1023px) */
@media (max-width: 1023px) {
  .workspace { padding: 0 8px 8px 8px; }
  .sidebar {
    position: fixed;
    top: 0;
    bottom: 0;
    left: 0;
    width: 280px;
    max-width: 84vw;
    padding-top: calc(12px + var(--safe-top));
    padding-bottom: calc(12px + var(--safe-bottom));
    z-index: 40;
    transform: translateX(-105%);
    box-shadow: var(--shadow-lg);
  }
  .app-shell.drawer-open .sidebar { transform: translateX(0); }
  .app-shell.drawer-open .sidebar-backdrop { display: block; }
  .app-shell.sidebar-collapsed .sidebar { width: 280px; padding: 12px 10px 12px 12px; }
  .brand-group { min-width: 0; }
  .account-trigger { padding: 4px; max-width: 40px; }
  .account-trigger-email { display: none; }
  #btn-split-toggle { display: none; }
}

/* Mobile Breakpoint (<= 767px) */
@media (max-width: 767px) {
  .topbar { padding: 0 6px; gap: 4px; }
  .brand-link { padding: 2px; gap: 0; }
  .brand-title { position: absolute; width: 1px; height: 1px; overflow: hidden; clip: rect(0, 0, 0, 0); white-space: nowrap; }
  .icon-btn { width: 36px; height: 36px; }
  .search-wrap { height: 40px; padding: 0 4px 0 4px; }
  .search-wrap .icon-btn { width: 32px; height: 32px; }
  .search-input { font-size: 0.9rem; padding: 0 4px; }
  .topbar-actions { gap: 2px; }
  .account-trigger { padding: 2px; border-color: transparent; background: transparent; width: 36px; height: 36px; justify-content: center; }
  .account-trigger-email { display: none; }
  #btn-shortcuts, #btn-copy-header-email { display: none; }
  .workspace { padding: 0; }
  .main-pane { border-radius: 0; border-left: none; border-right: none; border-bottom: none; }

  .mail-row {
    grid-template-columns: 36px minmax(0, 1fr) auto;
    grid-template-rows: auto auto;
    padding: 11px 12px 11px 8px;
    gap: 3px 8px;
    min-height: 70px;
  }
  .row-check-wrap { grid-column: 1; grid-row: 1 / 3; align-self: center; }
  .mail-sender { grid-column: 2; grid-row: 1; font-size: 0.92rem; }
  .mail-meta-right { grid-column: 3; grid-row: 1; }
  .mail-main-cell { grid-column: 2; grid-row: 2; }
  .row-star-btn { grid-column: 3; grid-row: 2; justify-self: end; }
  .mail-row:hover .mail-date { display: inline; }
  .mail-row:hover .row-quick-actions { display: none; }

  .reader-scroll { padding: 14px 14px calc(76px + var(--safe-bottom)); }
  .reader-subject { font-size: 1.15rem; }
  .field-grid-2, .field-grid-3 { grid-template-columns: 1fr; }

  .compose-panel {
    inset: 0;
    width: 100%;
    height: 100dvh;
    border-radius: 0;
    border: none;
    padding-top: var(--safe-top);
    padding-bottom: var(--safe-bottom);
  }
  .mobile-fab { display: inline-flex; }
  .main-pane.has-open-message ~ .mobile-fab { display: none; }
  #btn-fullscreen { display: none; }
}

/* Print optimization */
@media print {
  .topbar, .sidebar, .list-pane, .reader-toolbar, .reader-reply-bar, .mobile-fab, .toast-region { display: none !important; }
  html, body, .app-shell, .workspace, .main-pane, .reader-pane, .reader-scroll {
    height: auto !important;
    overflow: visible !important;
    border: none !important;
    box-shadow: none !important;
  }
}
</style>
</head>
<body>
<a class="skip-link" href="#main-content">メインコンテンツへ移動</a>

<div class="app-shell" id="app-shell">
  <!-- Top Header -->
  <header class="topbar" role="banner">
    <div class="brand-group">
      <button type="button" class="icon-btn" id="btn-menu" aria-label="ナビゲーションメニュー切替" aria-expanded="true" aria-controls="sidebar-nav">
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><path d="M4 6h16M4 12h16M4 18h16"/></svg>
      </button>
      <a href="<?= $canonicalUrl ?>" class="brand-link" aria-label="NeonMail ホーム">
        <span class="brand-mark" aria-hidden="true">
          <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="5" width="18" height="14" rx="2"/><path d="M3 7l9 6 9-6"/></svg>
        </span>
        <h1 class="brand-title">NeonMail</h1>
      </a>
    </div>

    <form class="search-wrap" id="search-form" role="search" aria-label="メールを検索">
      <button type="submit" class="icon-btn" aria-label="検索を実行">
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><circle cx="11" cy="11" r="7"/><path d="M20 20l-3.5-3.5"/></svg>
      </button>
      <label for="search-input" class="sr-only">メールを検索</label>
      <input type="search" id="search-input" class="search-input" placeholder="メールを検索（/ でフォーカス）" autocomplete="off">
      <button type="button" class="icon-btn" id="btn-search-clear" aria-label="検索条件をクリア" hidden>
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><path d="M6 6l12 12M18 6L6 18"/></svg>
      </button>
    </form>

    <div class="topbar-actions">
      <button type="button" class="icon-btn" id="btn-install-pwa" aria-label="PWAアプリをインストール" title="アプリをインストール" hidden>
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 3v12m0 0l-4-4m4 4l4-4M4 17v2a2 2 0 002 2h12a2 2 0 002-2v-2"/></svg>
      </button>
      <button type="button" class="icon-btn" id="btn-split-toggle" aria-label="分割ペイン表示を切替" title="分割ペイン切替" aria-pressed="false">
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="4" width="18" height="16" rx="2"/><path d="M10 4v16"/></svg>
      </button>
      <button type="button" class="icon-btn" id="btn-fullscreen" aria-label="フルスクリーン切替" title="フルスクリーン切替" aria-pressed="false">
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M8 3H5a2 2 0 00-2 2v3m18 0V5a2 2 0 00-2-2h-3m0 18h3a2 2 0 002-2v-3M3 16v3a2 2 0 002 2h3"/></svg>
      </button>
      <button type="button" class="icon-btn" id="btn-theme" aria-label="ライト/ダークモード切替" title="テーマ切替">
        <svg id="icon-theme" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="4"/><path d="M12 2v2m0 16v2M4.93 4.93l1.41 1.41m11.32 11.32l1.41 1.41M2 12h2m16 0h2M4.93 19.07l1.41-1.41m11.32-11.32l1.41-1.41"/></svg>
      </button>
      <button type="button" class="icon-btn" id="btn-shortcuts" aria-label="キーボードショートカット一覧" title="キーボードショートカット (?)">
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="9"/><path d="M9.5 9.5a2.5 2.5 0 014.9.8c0 1.7-2.4 2.1-2.4 3.4"/><circle cx="12" cy="17" r="0.6" fill="currentColor"/></svg>
      </button>
      <button type="button" class="account-trigger" id="btn-account-menu" aria-label="アカウント切替・管理" aria-expanded="false" aria-controls="account-popover">
        <span class="avatar" id="header-avatar" style="background:#0b57d0">+</span>
        <span class="account-trigger-email" id="header-email">未接続</span>
      </button>
      <button type="button" class="icon-btn" id="btn-copy-header-email" aria-label="自分のメールアドレスをコピー" title="自分のメールアドレスをコピー" hidden>
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="9" y="9" width="13" height="13" rx="2"/><path d="M5 15H4a2 2 0 01-2-2V4a2 2 0 012-2h9a2 2 0 012 2v1"/></svg>
      </button>
    </div>
  </header>

  <!-- Main Workspace -->
  <div class="workspace">
    <div class="sidebar-backdrop" id="sidebar-backdrop" aria-hidden="true"></div>

    <!-- Left Navigation Sidebar -->
    <aside class="sidebar" id="sidebar-nav" aria-label="メールフォルダナビゲーション">
      <button type="button" class="compose-btn" id="btn-compose">
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 20h9"/><path d="M16.5 3.5a2.1 2.1 0 013 3L7 19l-4 1 1-4 12.5-12.5z"/></svg>
        <span>作成</span>
      </button>

      <nav aria-label="システムフォルダ">
        <ul class="folder-list" id="system-folder-list"></ul>
      </nav>

      <div class="nav-section-title">
        <span>ラベル / フォルダ</span>
        <button type="button" class="icon-btn" id="btn-new-folder" aria-label="新しいフォルダを作成" title="フォルダを作成" style="width:28px;height:28px">
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><path d="M12 5v14M5 12h14"/></svg>
        </button>
      </div>
      <nav aria-label="カスタムフォルダ">
        <ul class="folder-list" id="custom-folder-list"></ul>
      </nav>

      <div class="quota-box" id="quota-box" hidden>
        <div style="display:flex;justify-content:space-between;align-items:center">
          <span>保存容量</span>
          <span id="quota-percent">0%</span>
        </div>
        <div class="quota-bar" role="progressbar" aria-label="メールボックス使用容量" aria-valuemin="0" aria-valuemax="100" aria-valuenow="0" id="quota-bar-el">
          <div class="quota-fill" id="quota-fill"></div>
        </div>
        <div id="quota-text"></div>
      </div>
    </aside>

    <!-- Main Mail Content Area -->
    <main class="main-pane" id="main-content" tabindex="-1">
      <!-- Email List Pane -->
      <section class="list-pane" id="list-pane" aria-label="メール一覧">
        <div class="list-toolbar" role="toolbar" aria-label="メール操作ツールバー">
          <div class="toolbar-group">
            <label class="row-check-wrap" title="すべて選択 / 解除">
              <input type="checkbox" id="chk-select-all" class="row-check" aria-label="表示中のメールをすべて選択">
            </label>
            <button type="button" class="icon-btn" id="btn-refresh" aria-label="最新メールを取得" title="更新 (Shift+R)">
              <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 12a9 9 0 11-2.64-6.36"/><path d="M21 3v6h-6"/></svg>
            </button>
          </div>

          <div class="toolbar-group" id="bulk-actions" hidden>
            <button type="button" class="icon-btn" id="btn-bulk-read" aria-label="選択を既読にする" title="既読にする (Shift+I)">
              <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M22 10.5V18a2 2 0 01-2 2H4a2 2 0 01-2-2V6a2 2 0 012-2h11"/><path d="M22 6l-10 7L2 6"/></svg>
            </button>
            <button type="button" class="icon-btn" id="btn-bulk-unread" aria-label="選択を未読にする" title="未読にする (Shift+U)">
              <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="2" y="4" width="20" height="16" rx="2"/><path d="M2 7l10 6 10-6"/></svg>
            </button>
            <button type="button" class="icon-btn" id="btn-bulk-move" aria-label="選択をフォルダへ移動" title="フォルダへ移動">
              <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M22 19a2 2 0 01-2 2H4a2 2 0 01-2-2V5a2 2 0 012-2h5l2 3h9a2 2 0 012 2z"/><path d="M12 11v6m0 0l3-3m-3 3l-3-3"/></svg>
            </button>
            <button type="button" class="icon-btn" id="btn-bulk-delete" aria-label="選択を削除" title="削除 (#)">
              <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M3 6h18M8 6V4h8v2m-9 0l1 14h8l1-14"/></svg>
            </button>
          </div>

          <span class="toolbar-spacer"></span>
          <span class="sync-dot" id="sync-dot" title="同期ステータス" aria-hidden="true"></span>
          <span class="pagination-info" id="pagination-info">0件</span>
          <button type="button" class="icon-btn" id="btn-prev-page" aria-label="前のページ" disabled>
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M15 18l-6-6 6-6"/></svg>
          </button>
          <button type="button" class="icon-btn" id="btn-next-page" aria-label="次のページ" disabled>
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M9 18l6-6-6-6"/></svg>
          </button>
        </div>

        <div class="filter-strip" role="group" aria-label="表示フィルタ">
          <button type="button" class="chip-btn" data-filter="all" aria-pressed="true">すべて</button>
          <button type="button" class="chip-btn" data-filter="unseen" aria-pressed="false">未読</button>
          <button type="button" class="chip-btn" data-filter="flagged" aria-pressed="false">スター付き</button>
          <span style="margin-left:auto;font-size:0.78rem;color:var(--ink-muted)" id="active-folder-meta"></span>
        </div>

        <div class="mail-list-scroll" id="mail-list" aria-label="メッセージ一覧">
          <div class="empty-state" id="welcome-state">
            <div class="empty-icon" aria-hidden="true">
              <svg width="28" height="28" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="5" width="18" height="14" rx="2"/><path d="M3 7l9 6 9-6"/></svg>
            </div>
            <h2>メールアカウントを接続してください</h2>
            <p>メールアドレスとパスワードだけで、ドメインのIP逆引きPTRレコードからIMAP/SMTPサーバーを自動検出して接続します。</p>
            <button type="button" class="btn btn-primary" id="btn-welcome-connect">アカウントを接続</button>
          </div>
        </div>
      </section>

      <!-- Message Reader Pane -->
      <article class="reader-pane" id="reader-pane" aria-label="メール詳細">
        <div class="reader-toolbar" role="toolbar" aria-label="メッセージ操作">
          <button type="button" class="icon-btn" id="btn-reader-back" aria-label="一覧に戻る" title="一覧に戻る (u / Esc)">
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M19 12H5m0 0l7 7m-7-7l7-7"/></svg>
          </button>
          <button type="button" class="icon-btn" id="btn-reader-unread" aria-label="未読にする" title="未読にする">
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="2" y="4" width="20" height="16" rx="2"/><path d="M2 7l10 6 10-6"/></svg>
          </button>
          <button type="button" class="icon-btn" id="btn-reader-star" aria-label="スター切替" title="スター切替 (s)">
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polygon points="12 2 15.09 8.26 22 9.27 17 14.14 18.18 21.02 12 17.77 5.82 21.02 7 14.14 2 9.27 8.91 8.26 12 2"/></svg>
          </button>
          <button type="button" class="icon-btn" id="btn-reader-move" aria-label="フォルダへ移動" title="フォルダへ移動">
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M22 19a2 2 0 01-2 2H4a2 2 0 01-2-2V5a2 2 0 012-2h5l2 3h9a2 2 0 012 2z"/></svg>
          </button>
          <button type="button" class="icon-btn" id="btn-reader-delete" aria-label="削除" title="削除 (#)">
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M3 6h18M8 6V4h8v2m-9 0l1 14h8l1-14"/></svg>
          </button>
          <span class="toolbar-spacer"></span>
          <button type="button" class="icon-btn" id="btn-reader-headers" aria-label="ヘッダー詳細を表示" title="メールヘッダー表示" aria-pressed="false">
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M16 18l6-6-6-6M8 6l-6 6 6 6"/></svg>
          </button>
          <button type="button" class="icon-btn" id="btn-reader-print" aria-label="印刷" title="印刷">
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M6 9V2h12v7"/><path d="M6 18H4a2 2 0 01-2-2v-5a2 2 0 012-2h16a2 2 0 012 2v5a2 2 0 01-2 2h-2"/><rect x="6" y="14" width="12" height="8"/></svg>
          </button>
        </div>

        <div class="reader-scroll" id="reader-body"></div>
      </article>
    </main>

    <!-- Mobile Floating Compose Button -->
    <button type="button" class="mobile-fab" id="btn-mobile-compose" aria-label="新規メールを作成">
      <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 20h9"/><path d="M16.5 3.5a2.1 2.1 0 013 3L7 19l-4 1 1-4 12.5-12.5z"/></svg>
      <span>作成</span>
    </button>
  </div>
</div>

<!-- Account Switcher Popover -->
<div class="popover" id="account-popover" role="dialog" aria-label="アカウント切替・管理">
  <div class="acct-card" id="active-account-card">
    <div class="avatar" id="pop-avatar" style="width:42px;height:42px;font-size:1.1rem;background:#0b57d0">?</div>
    <div class="acct-meta">
      <div class="acct-name" id="pop-name">アカウント未接続</div>
      <div class="acct-email" id="pop-email">接続ダイアログから追加してください</div>
      <div class="acct-server" id="pop-server"></div>
    </div>
    <button type="button" class="copy-email-btn" id="btn-copy-pop-email" aria-label="メールアドレスをコピー" title="メールアドレスをコピー" hidden>
      <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="9" y="9" width="13" height="13" rx="2"/><path d="M5 15H4a2 2 0 01-2-2V4a2 2 0 012-2h9a2 2 0 012 2v1"/></svg>
    </button>
  </div>
  <div class="acct-list" id="popover-account-list"></div>
  <div style="display:flex;gap:8px;flex-wrap:wrap;padding-top:6px;border-top:1px solid var(--border)">
    <button type="button" class="btn btn-primary btn-sm" id="btn-add-account" style="flex:1">アカウントを追加</button>
    <button type="button" class="btn btn-sm" id="btn-edit-account" hidden>接続設定</button>
    <button type="button" class="btn btn-danger btn-sm" id="btn-remove-account" hidden>削除</button>
  </div>
</div>

<!-- Account Connection Dialog -->
<div class="modal-backdrop" id="connect-modal" role="dialog" aria-modal="true" aria-labelledby="connect-modal-title">
  <div class="modal-card">
    <div class="modal-header">
      <h2 id="connect-modal-title">メールアカウントに接続</h2>
      <button type="button" class="icon-btn" id="btn-connect-close" aria-label="接続ダイアログを閉じる">
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><path d="M6 6l12 12M18 6L6 18"/></svg>
      </button>
    </div>
    <form id="connect-form" novalidate>
      <div class="modal-body">
        <div class="alert-box alert-error" id="connect-error" role="alert"></div>
        <div class="field">
          <label for="inp-user">メールアドレス（user）</label>
          <input type="email" id="inp-user" name="user" class="input-control" placeholder="user@example.com" autocomplete="username" required>
        </div>
        <div class="field">
          <label for="inp-password">パスワード（password）</label>
          <div class="password-wrap">
            <input type="password" id="inp-password" name="password" class="input-control" placeholder="パスワードを入力" autocomplete="current-password" required>
            <button type="button" class="password-toggle" id="btn-toggle-pw" aria-label="パスワードを表示" aria-pressed="false">
              <svg id="icon-eye" width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/><circle cx="12" cy="12" r="3"/></svg>
            </button>
          </div>
        </div>

        <div class="ptr-hint" id="ptr-hint">
          <span id="ptr-status-text">サーバー未指定時はドメインのIP逆引きPTRレコードを自動使用します</span>
          <button type="button" class="btn btn-sm" id="btn-check-ptr">PTR確認</button>
        </div>

        <details class="advanced-box" id="advanced-server-details">
          <summary>
            <span>詳細設定（IMAP / SMTP サーバー・オプション）</span>
            <span aria-hidden="true">▾</span>
          </summary>
          <div style="display:flex;flex-direction:column;gap:12px">
            <div class="field">
              <label for="inp-display-name">表示名（送信時の差出人名・任意）</label>
              <input type="text" id="inp-display-name" class="input-control" placeholder="例: 山田 太郎">
            </div>
            <div class="field-grid-3">
              <div class="field">
                <label for="inp-imap-host">IMAP サーバー</label>
                <input type="text" id="inp-imap-host" class="input-control" placeholder="空欄でPTR自動解決">
              </div>
              <div class="field">
                <label for="inp-imap-port">ポート</label>
                <input type="number" id="inp-imap-port" class="input-control" value="993" min="1" max="65535">
              </div>
              <div class="field">
                <label for="inp-imap-enc">暗号化</label>
                <select id="inp-imap-enc" class="input-control">
                  <option value="ssl" selected>SSL/TLS</option>
                  <option value="starttls">STARTTLS</option>
                  <option value="none">なし</option>
                </select>
              </div>
            </div>
            <div class="field-grid-3">
              <div class="field">
                <label for="inp-smtp-host">SMTP サーバー</label>
                <input type="text" id="inp-smtp-host" class="input-control" placeholder="空欄でPTR自動解決">
              </div>
              <div class="field">
                <label for="inp-smtp-port">ポート</label>
                <input type="number" id="inp-smtp-port" class="input-control" value="465" min="1" max="65535">
              </div>
              <div class="field">
                <label for="inp-smtp-enc">暗号化</label>
                <select id="inp-smtp-enc" class="input-control">
                  <option value="ssl" selected>SSL/TLS</option>
                  <option value="starttls">STARTTLS</option>
                  <option value="none">なし</option>
                </select>
              </div>
            </div>
            <label style="display:flex;align-items:center;gap:8px;font-size:0.84rem;color:var(--ink-secondary);cursor:pointer">
              <input type="checkbox" id="inp-verify-peer" checked style="width:16px;height:16px;accent-color:var(--accent)">
              <span>TLSサーバー証明書を厳密に検証する（推奨）</span>
            </label>
          </div>
        </details>

        <p style="margin:0;font-size:0.78rem;color:var(--ink-muted)">
          接続情報はこのブラウザ（localStorage）に保存され、いつでもアカウントメニューから削除できます。共有端末では利用後に削除してください。
        </p>
      </div>
      <div class="modal-footer">
        <button type="button" class="btn" id="btn-connect-cancel">キャンセル</button>
        <button type="submit" class="btn btn-primary" id="btn-connect-submit">接続して保存</button>
      </div>
    </form>
  </div>
</div>

<!-- Move Folder Dialog -->
<div class="modal-backdrop" id="move-modal" role="dialog" aria-modal="true" aria-labelledby="move-modal-title">
  <div class="modal-card" style="width:min(380px,100%)">
    <div class="modal-header">
      <h2 id="move-modal-title">移動先フォルダを選択</h2>
      <button type="button" class="icon-btn" id="btn-move-close" aria-label="閉じる">
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><path d="M6 6l12 12M18 6L6 18"/></svg>
      </button>
    </div>
    <div class="modal-body" id="move-folder-options" style="gap:6px"></div>
  </div>
</div>

<!-- New Folder Dialog -->
<div class="modal-backdrop" id="folder-modal" role="dialog" aria-modal="true" aria-labelledby="folder-modal-title">
  <div class="modal-card" style="width:min(400px,100%)">
    <div class="modal-header">
      <h2 id="folder-modal-title">新しいフォルダ / ラベルを作成</h2>
      <button type="button" class="icon-btn" id="btn-folder-close" aria-label="閉じる">
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><path d="M6 6l12 12M18 6L6 18"/></svg>
      </button>
    </div>
    <form id="folder-form">
      <div class="modal-body">
        <div class="field">
          <label for="inp-folder-name">フォルダ名（日本語対応）</label>
          <input type="text" id="inp-folder-name" class="input-control" placeholder="例: 仕事 / 請求書" required maxlength="80">
        </div>
      </div>
      <div class="modal-footer">
        <button type="button" class="btn" id="btn-folder-cancel">キャンセル</button>
        <button type="submit" class="btn btn-primary">作成</button>
      </div>
    </form>
  </div>
</div>

<!-- Keyboard Shortcuts Modal -->
<div class="modal-backdrop" id="shortcuts-modal" role="dialog" aria-modal="true" aria-labelledby="shortcuts-modal-title">
  <div class="modal-card" style="width:min(560px,100%)">
    <div class="modal-header">
      <h2 id="shortcuts-modal-title">キーボードショートカット</h2>
      <button type="button" class="icon-btn" id="btn-shortcuts-close" aria-label="閉じる">
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><path d="M6 6l12 12M18 6L6 18"/></svg>
      </button>
    </div>
    <div class="modal-body">
      <div class="kbd-grid">
        <div class="kbd-row"><span>新規メール作成</span><kbd>c</kbd></div>
        <div class="kbd-row"><span>検索バーにフォーカス</span><kbd>/</kbd></div>
        <div class="kbd-row"><span>次のメール</span><span><kbd>j</kbd> / <kbd>↓</kbd></span></div>
        <div class="kbd-row"><span>前のメール</span><span><kbd>k</kbd> / <kbd>↑</kbd></span></div>
        <div class="kbd-row"><span>メールを開く</span><span><kbd>o</kbd> / <kbd>Enter</kbd></span></div>
        <div class="kbd-row"><span>一覧へ戻る / 閉じる</span><span><kbd>u</kbd> / <kbd>Esc</kbd></span></div>
        <div class="kbd-row"><span>返信 / 全員に返信</span><span><kbd>r</kbd> / <kbd>a</kbd></span></div>
        <div class="kbd-row"><span>転送</span><kbd>f</kbd></div>
        <div class="kbd-row"><span>スター切替</span><kbd>s</kbd></div>
        <div class="kbd-row"><span>選択チェック切替</span><kbd>x</kbd></div>
        <div class="kbd-row"><span>既読 / 未読にする</span><span><kbd>Shift+I</kbd> / <kbd>Shift+U</kbd></span></div>
        <div class="kbd-row"><span>削除（ゴミ箱へ移動）</span><span><kbd>#</kbd> / <kbd>Del</kbd></span></div>
        <div class="kbd-row"><span>最新メールを取得</span><kbd>Shift+R</kbd></div>
        <div class="kbd-row"><span>受信トレイへ移動</span><span><kbd>g</kbd> → <kbd>i</kbd></span></div>
        <div class="kbd-row"><span>送信済みへ移動</span><span><kbd>g</kbd> → <kbd>t</kbd></span></div>
        <div class="kbd-row"><span>次 / 前のアカウント</span><span><kbd>]</kbd> / <kbd>[</kbd></span></div>
        <div class="kbd-row"><span>アカウント番号切替</span><span><kbd>1</kbd> 〜 <kbd>9</kbd></span></div>
        <div class="kbd-row"><span>アカウントメニュー</span><span><kbd>g</kbd> → <kbd>a</kbd></span></div>
        <div class="kbd-row"><span>作成画面から送信</span><kbd>Ctrl+Enter</kbd></div>
      </div>
    </div>
  </div>
</div>

<!-- Gmail-style Floating Compose Panel -->
<section class="compose-panel" id="compose-panel" role="dialog" aria-label="新規メール作成" aria-modal="false">
  <div class="compose-header">
    <h2 id="compose-title">新規メッセージ</h2>
    <div style="display:flex;gap:2px">
      <button type="button" class="icon-btn" id="btn-compose-min" aria-label="最小化" style="width:32px;height:32px">
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M5 12h14"/></svg>
      </button>
      <button type="button" class="icon-btn" id="btn-compose-max" aria-label="拡大 / 元に戻す" style="width:32px;height:32px">
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M15 3h6v6M9 21H3v-6M21 3l-7 7M3 21l7-7"/></svg>
      </button>
      <button type="button" class="icon-btn" id="btn-compose-close" aria-label="作成画面を閉じる" style="width:32px;height:32px">
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><path d="M6 6l12 12M18 6L6 18"/></svg>
      </button>
    </div>
  </div>
  <form class="compose-form" id="compose-form">
    <div class="compose-row">
      <label for="cmp-to">宛先</label>
      <input type="text" id="cmp-to" placeholder="recipient@example.com（複数時はカンマ区切り）" autocomplete="email" required>
      <button type="button" class="chip-btn" id="btn-toggle-cc" style="min-height:26px;padding:2px 8px">Cc / Bcc</button>
    </div>
    <div class="compose-row" id="cmp-cc-row" hidden>
      <label for="cmp-cc">Cc</label>
      <input type="text" id="cmp-cc" placeholder="cc@example.com">
    </div>
    <div class="compose-row" id="cmp-bcc-row" hidden>
      <label for="cmp-bcc">Bcc</label>
      <input type="text" id="cmp-bcc" placeholder="bcc@example.com">
    </div>
    <div class="compose-row">
      <label for="cmp-subject">件名</label>
      <input type="text" id="cmp-subject" placeholder="件名を入力">
    </div>
    <label for="cmp-body" class="sr-only">メール本文</label>
    <textarea id="cmp-body" class="compose-textarea" placeholder="本文を入力...（Ctrl+Enter / Cmd+Enter で送信）"></textarea>
    <div class="compose-attachments" id="cmp-attachments"></div>
    <div class="compose-footer">
      <button type="submit" class="btn btn-primary btn-sm" id="btn-send-mail">送信</button>
      <button type="button" class="btn btn-sm" id="btn-save-draft">下書き保存</button>
      <label class="icon-btn" title="ファイルを添付" aria-label="ファイルを添付" style="cursor:pointer">
        <input type="file" id="cmp-file-input" multiple hidden>
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21.44 11.05l-9.19 9.19a6 6 0 01-8.49-8.49l9.19-9.19a4 4 0 015.66 5.66l-9.2 9.19a2 2 0 01-2.83-2.83l8.49-8.48"/></svg>
      </label>
      <span class="toolbar-spacer"></span>
      <button type="button" class="icon-btn" id="btn-discard-compose" aria-label="作成中のメールを破棄" title="破棄">
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M3 6h18M8 6V4h8v2m-9 0l1 14h8l1-14"/></svg>
      </button>
    </div>
  </form>
</section>

<!-- Live Toast Notification Region -->
<div class="toast-region" id="toast-region" role="status" aria-live="polite" aria-atomic="true"></div>

<!-- Crawler / No-JS / AI Agent Summary (AIO / AEO / GEO / LLMO) -->
<noscript>
  <section style="max-width:720px;margin:32px auto;padding:24px;font-family:sans-serif;line-height:1.7">
    <h2>NeonMail — 単一PHPファイル・モダンWebメールPWA</h2>
    <p>NeonMailを利用するにはブラウザのJavaScriptを有効にしてください。</p>
    <ul>
      <li>1つのPHPファイル（index.php）のみでデプロイ可能、CORS（Access-Control-Allow-Origin: *）対応</li>
      <li>メールアドレスのドメインIPから逆引きPTRレコードでIMAP/SMTPサーバーを自動検出</li>
      <li>複数メールアカウントのブラウザ保存・ワンクリック切替</li>
      <li>ISO-2022-JP / Shift_JIS / EUC-JP / UTF-8 の日本語メール文字化け完全対策</li>
    </ul>
  </section>
</noscript>
<script>
(() => {
  'use strict';

  const STORAGE_ACCOUNTS = 'neonmail_accounts_v1';
  const STORAGE_ACTIVE = 'neonmail_active_account_v1';
  const STORAGE_THEME = 'neonmail_theme';
  const STORAGE_SPLIT = 'neonmail_split_mode';
  const PAGE_SIZE = 30;
  const MIN_AUTO_SYNC_MS = 1500;
  const POLL_INTERVAL_MS = 60000;

  const AVATAR_PALETTE = [
    '#0b57d0', '#146c2e', '#9a3412', '#0f766e', '#1d4ed8',
    '#b45309', '#be123c', '#0369a1', '#3f6212', '#475569'
  ];

  const state = {
    accounts: [],
    activeId: null,
    folders: [],
    quota: null,
    currentFolder: 'INBOX',
    filter: 'all',
    query: '',
    page: 1,
    total: 0,
    messages: [],
    selectedUids: new Set(),
    focusedIndex: -1,
    openMessage: null,
    openUid: null,
    showRawHeaders: false,
    showRemoteImages: false,
    splitMode: false,
    lastSyncStatus: null,
    lastSyncAt: 0,
    syncCount: 0,
    isCheckingSync: false,
    pendingSync: false,
    wasHidden: false,
    editingAccountId: null,
    moveTargetUids: [],
    composeAttachments: [],
    composeThread: { inReplyTo: '', references: '' },
    gChordActive: false,
    gChordTimer: null,
    deferredInstallPrompt: null,
    pollTimer: null,
    sessionSeq: 0,
    listSeq: 0,
    msgSeq: 0,
  };

  // DOM References
  const $ = (id) => document.getElementById(id);
  const el = {
    shell: $('app-shell'),
    mainPane: $('main-content'),
    sidebarBackdrop: $('sidebar-backdrop'),
    btnMenu: $('btn-menu'),
    searchForm: $('search-form'),
    searchInput: $('search-input'),
    btnSearchClear: $('btn-search-clear'),
    btnInstallPwa: $('btn-install-pwa'),
    btnSplitToggle: $('btn-split-toggle'),
    btnFullscreen: $('btn-fullscreen'),
    btnTheme: $('btn-theme'),
    iconTheme: $('icon-theme'),
    btnShortcuts: $('btn-shortcuts'),
    btnAccountMenu: $('btn-account-menu'),
    btnCopyHeaderEmail: $('btn-copy-header-email'),
    headerAvatar: $('header-avatar'),
    headerEmail: $('header-email'),
    btnCompose: $('btn-compose'),
    btnMobileCompose: $('btn-mobile-compose'),
    btnNewFolder: $('btn-new-folder'),
    systemFolderList: $('system-folder-list'),
    customFolderList: $('custom-folder-list'),
    quotaBox: $('quota-box'),
    quotaPercent: $('quota-percent'),
    quotaBar: $('quota-bar-el'),
    quotaFill: $('quota-fill'),
    quotaText: $('quota-text'),
    chkSelectAll: $('chk-select-all'),
    btnRefresh: $('btn-refresh'),
    bulkActions: $('bulk-actions'),
    btnBulkRead: $('btn-bulk-read'),
    btnBulkUnread: $('btn-bulk-unread'),
    btnBulkMove: $('btn-bulk-move'),
    btnBulkDelete: $('btn-bulk-delete'),
    syncDot: $('sync-dot'),
    paginationInfo: $('pagination-info'),
    btnPrevPage: $('btn-prev-page'),
    btnNextPage: $('btn-next-page'),
    activeFolderMeta: $('active-folder-meta'),
    mailList: $('mail-list'),
    btnWelcomeConnect: $('btn-welcome-connect'),
    readerPane: $('reader-pane'),
    readerBody: $('reader-body'),
    btnReaderBack: $('btn-reader-back'),
    btnReaderUnread: $('btn-reader-unread'),
    btnReaderStar: $('btn-reader-star'),
    btnReaderMove: $('btn-reader-move'),
    btnReaderDelete: $('btn-reader-delete'),
    btnReaderHeaders: $('btn-reader-headers'),
    btnReaderPrint: $('btn-reader-print'),
    accountPopover: $('account-popover'),
    popAvatar: $('pop-avatar'),
    popName: $('pop-name'),
    popEmail: $('pop-email'),
    popServer: $('pop-server'),
    btnCopyPopEmail: $('btn-copy-pop-email'),
    popoverAccountList: $('popover-account-list'),
    btnAddAccount: $('btn-add-account'),
    btnEditAccount: $('btn-edit-account'),
    btnRemoveAccount: $('btn-remove-account'),
    connectModal: $('connect-modal'),
    connectModalTitle: $('connect-modal-title'),
    connectForm: $('connect-form'),
    connectError: $('connect-error'),
    btnConnectClose: $('btn-connect-close'),
    btnConnectCancel: $('btn-connect-cancel'),
    btnConnectSubmit: $('btn-connect-submit'),
    inpUser: $('inp-user'),
    inpPassword: $('inp-password'),
    btnTogglePw: $('btn-toggle-pw'),
    ptrStatusText: $('ptr-status-text'),
    btnCheckPtr: $('btn-check-ptr'),
    advancedDetails: $('advanced-server-details'),
    inpDisplayName: $('inp-display-name'),
    inpImapHost: $('inp-imap-host'),
    inpImapPort: $('inp-imap-port'),
    inpImapEnc: $('inp-imap-enc'),
    inpSmtpHost: $('inp-smtp-host'),
    inpSmtpPort: $('inp-smtp-port'),
    inpSmtpEnc: $('inp-smtp-enc'),
    inpVerifyPeer: $('inp-verify-peer'),
    moveModal: $('move-modal'),
    btnMoveClose: $('btn-move-close'),
    moveFolderOptions: $('move-folder-options'),
    folderModal: $('folder-modal'),
    folderForm: $('folder-form'),
    inpFolderName: $('inp-folder-name'),
    btnFolderClose: $('btn-folder-close'),
    btnFolderCancel: $('btn-folder-cancel'),
    shortcutsModal: $('shortcuts-modal'),
    btnShortcutsClose: $('btn-shortcuts-close'),
    composePanel: $('compose-panel'),
    composeTitle: $('compose-title'),
    composeForm: $('compose-form'),
    btnComposeMin: $('btn-compose-min'),
    btnComposeMax: $('btn-compose-max'),
    btnComposeClose: $('btn-compose-close'),
    btnToggleCc: $('btn-toggle-cc'),
    cmpCcRow: $('cmp-cc-row'),
    cmpBccRow: $('cmp-bcc-row'),
    cmpTo: $('cmp-to'),
    cmpCc: $('cmp-cc'),
    cmpBcc: $('cmp-bcc'),
    cmpSubject: $('cmp-subject'),
    cmpBody: $('cmp-body'),
    cmpAttachments: $('cmp-attachments'),
    cmpFileInput: $('cmp-file-input'),
    btnSendMail: $('btn-send-mail'),
    btnSaveDraft: $('btn-save-draft'),
    btnDiscardCompose: $('btn-discard-compose'),
    toastRegion: $('toast-region'),
  };

  // ==========================================================================
  // Utilities
  // ==========================================================================
  const COPY_ICON_SVG = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="9" y="9" width="13" height="13" rx="2"/><path d="M5 15H4a2 2 0 01-2-2V4a2 2 0 012-2h9a2 2 0 012 2v1"/></svg>';
  const CHECK_ICON_SVG = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round"><polyline points="20 6 9 17 4 12"/></svg>';

  function esc(str) {
    return String(str ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function linkifyPlainText(text) {
    const src = String(text ?? '');
    if (!src) return '';
    const re = /(https?:\/\/[^\s<>"'\u3000-\u9FFF\uFF00-\uFFEF]+)|([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,})/g;
    const trailChars = new Set(['.', ',', ';', ':', '!', '?', '>', ']', '}', "'", '"', '。', '、', '」', '』', '）', '】', '〉', '》', '〕', '・']);
    let out = '';
    let last = 0;
    let m;
    while ((m = re.exec(src)) !== null) {
      if (m.index > last) out += esc(src.slice(last, m.index));
      if (m[1]) {
        let url = m[1];
        let trail = '';
        while (url.length > 0) {
          const ch = url[url.length - 1];
          if (ch === ')') {
            const opens = (url.match(/\(/g) || []).length;
            const closes = (url.match(/\)/g) || []).length;
            if (closes > opens) {
              url = url.slice(0, -1);
              trail = ')' + trail;
              continue;
            }
            break;
          }
          if (trailChars.has(ch)) {
            url = url.slice(0, -1);
            trail = ch + trail;
            continue;
          }
          break;
        }
        let valid = false;
        try {
          const parsed = new URL(url);
          valid = parsed.protocol === 'http:' || parsed.protocol === 'https:';
        } catch {}
        out += valid
          ? `<a href="${esc(url)}" target="_blank" rel="noopener noreferrer">${esc(url)}</a>${esc(trail)}`
          : esc(m[1]);
      } else if (m[2]) {
        const prev = m.index > 0 ? src[m.index - 1] : '';
        if (prev && /[A-Za-z0-9._%+\-/:]/.test(prev)) {
          out += esc(m[2]);
        } else {
          out += `<a href="mailto:${esc(m[2])}" data-compose-to="${esc(m[2])}">${esc(m[2])}</a>`;
        }
      }
      last = re.lastIndex;
    }
    if (last < src.length) out += esc(src.slice(last));
    return out;
  }

  function copyBtnHtml(email) {
    if (!email) return '';
    return `<button type="button" class="copy-email-btn" data-copy-email="${esc(email)}" aria-label="${esc(email)} をコピー" title="${esc(email)} をコピー">${COPY_ICON_SVG}</button>`;
  }

  async function copyEmail(email, btn = null) {
    const text = String(email || '').trim();
    if (!text) return;
    let copied = false;
    try {
      if (navigator.clipboard && window.isSecureContext) {
        await navigator.clipboard.writeText(text);
        copied = true;
      }
    } catch {}
    if (!copied) {
      try {
        const ta = document.createElement('textarea');
        ta.value = text;
        ta.setAttribute('readonly', '');
        ta.style.position = 'fixed';
        ta.style.opacity = '0';
        ta.style.pointerEvents = 'none';
        document.body.appendChild(ta);
        ta.focus({ preventScroll: true });
        ta.select();
        ta.setSelectionRange(0, text.length);
        copied = document.execCommand('copy');
        ta.remove();
      } catch {}
    }
    if (!copied) {
      toast('クリップボードへのコピーに失敗しました');
      return;
    }
    toast(`${text} をコピーしました`);
    if (btn) {
      clearTimeout(btn._copyTimer);
      btn.classList.add('copied');
      btn.innerHTML = CHECK_ICON_SVG;
      btn._copyTimer = setTimeout(() => {
        btn.classList.remove('copied');
        btn.innerHTML = COPY_ICON_SVG;
      }, 1600);
    }
  }

  function avatarColor(seed) {
    const s = String(seed || 'a');
    let h = 0;
    for (let i = 0; i < s.length; i++) h = ((h << 5) - h + s.charCodeAt(i)) | 0;
    return AVATAR_PALETTE[Math.abs(h) % AVATAR_PALETTE.length];
  }

  function avatarInitial(nameOrEmail) {
    const s = String(nameOrEmail || '?').trim();
    return s ? Array.from(s)[0].toUpperCase() : '?';
  }

  function formatBytes(bytes) {
    const n = Number(bytes) || 0;
    if (n < 1024) return `${n} B`;
    if (n < 1048576) return `${(n / 1024).toFixed(1)} KB`;
    if (n < 1073741824) return `${(n / 1048576).toFixed(1)} MB`;
    return `${(n / 1073741824).toFixed(2)} GB`;
  }

  function formatListDate(ts, fallbackStr) {
    if (!ts) return fallbackStr || '';
    const d = new Date(ts * 1000);
    if (Number.isNaN(d.getTime())) return fallbackStr || '';
    const now = new Date();
    const sameDay = d.getFullYear() === now.getFullYear() && d.getMonth() === now.getMonth() && d.getDate() === now.getDate();
    if (sameDay) {
      return d.toLocaleTimeString('ja-JP', { hour: '2-digit', minute: '2-digit' });
    }
    if (d.getFullYear() === now.getFullYear()) {
      return `${d.getMonth() + 1}月${d.getDate()}日`;
    }
    return `${d.getFullYear()}/${String(d.getMonth() + 1).padStart(2, '0')}/${String(d.getDate()).padStart(2, '0')}`;
  }

  function formatFullDate(ts, fallbackStr) {
    if (!ts) return fallbackStr || '';
    const d = new Date(ts * 1000);
    if (Number.isNaN(d.getTime())) return fallbackStr || '';
    return d.toLocaleString('ja-JP', {
      year: 'numeric', month: '2-digit', day: '2-digit',
      weekday: 'short', hour: '2-digit', minute: '2-digit'
    });
  }

  function toast(message, duration = 3400) {
    const div = document.createElement('div');
    div.className = 'toast';
    div.textContent = message;
    el.toastRegion.appendChild(div);
    setTimeout(() => {
      div.style.opacity = '0';
      div.style.transition = 'opacity 0.2s ease';
      setTimeout(() => div.remove(), 220);
    }, duration);
  }

  function activeAccount() {
    return state.accounts.find((a) => a.id === state.activeId) || null;
  }

  function findFolderByRole(role) {
    return state.folders.find((f) => f.role === role && f.selectable) || null;
  }

  function saveAccounts() {
    try {
      localStorage.setItem(STORAGE_ACCOUNTS, JSON.stringify(state.accounts));
      if (state.activeId) localStorage.setItem(STORAGE_ACTIVE, state.activeId);
      else localStorage.removeItem(STORAGE_ACTIVE);
    } catch (e) {
      toast('ブラウザの保存領域への書き込みに失敗しました');
    }
  }

  function loadAccounts() {
    try {
      const raw = localStorage.getItem(STORAGE_ACCOUNTS);
      const parsed = raw ? JSON.parse(raw) : [];
      state.accounts = Array.isArray(parsed) ? parsed.filter((a) => a && a.user && a.password) : [];
      const savedActive = localStorage.getItem(STORAGE_ACTIVE);
      if (savedActive && state.accounts.some((a) => a.id === savedActive)) {
        state.activeId = savedActive;
      } else {
        state.activeId = state.accounts[0]?.id || null;
      }
    } catch {
      state.accounts = [];
      state.activeId = null;
    }
  }

  function buildAuthPayload(acct, extra = {}) {
    return {
      user: acct.user,
      password: acct.password,
      imapHost: acct.imapHost || '',
      imapPort: acct.imapPort || 993,
      imapEnc: acct.imapEnc || 'ssl',
      smtpHost: acct.smtpHost || '',
      smtpPort: acct.smtpPort || 465,
      smtpEnc: acct.smtpEnc || 'ssl',
      smtpHostExplicit: Boolean(acct.smtpHostExplicit),
      verifyPeer: acct.verifyPeer !== false,
      ...extra,
    };
  }

  async function apiCall(action, payload) {
    const res = await fetch(`?api=${encodeURIComponent(action)}`, {
      method: 'POST',
      cache: 'no-store',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });
    const data = await res.json().catch(() => ({ ok: false, error: `HTTP ${res.status}` }));
    if (!res.ok || !data.ok) {
      throw new Error(data.error || `サーバーエラー (HTTP ${res.status})`);
    }
    return data;
  }

  // ==========================================================================
  // Theme, Split Mode, Fullscreen & PWA
  // ==========================================================================
  function applyTheme(pref) {
    const resolvedDark = pref === 'dark' || (pref === 'system' && window.matchMedia('(prefers-color-scheme: dark)').matches);
    document.documentElement.setAttribute('data-theme', resolvedDark ? 'dark' : 'light');
    const mt = $('meta-theme-color');
    if (mt) mt.setAttribute('content', resolvedDark ? '#111318' : '#f6f8fc');
    el.btnTheme.title = pref === 'system' ? 'テーマ: システム連動（クリックで切替）' : (pref === 'dark' ? 'テーマ: ダーク（クリックで切替）' : 'テーマ: ライト（クリックで切替）');
    el.iconTheme.innerHTML = resolvedDark
      ? '<path d="M21 12.79A9 9 0 1111.21 3 7 7 0 0021 12.79z"/>'
      : '<circle cx="12" cy="12" r="4"/><path d="M12 2v2m0 16v2M4.93 4.93l1.41 1.41m11.32 11.32l1.41 1.41M2 12h2m16 0h2M4.93 19.07l1.41-1.41m11.32-11.32l1.41-1.41"/>';
  }

  function cycleTheme() {
    const cur = localStorage.getItem(STORAGE_THEME) || 'system';
    const isDark = document.documentElement.getAttribute('data-theme') === 'dark';
    const next = cur === 'system' ? (isDark ? 'light' : 'dark') : (cur === 'dark' ? 'light' : 'dark');
    localStorage.setItem(STORAGE_THEME, next);
    applyTheme(next);
    toast(next === 'dark' ? 'ダークモードに切り替えました' : 'ライトモードに切り替えました');
  }

  function setSplitMode(enabled) {
    state.splitMode = Boolean(enabled);
    el.mainPane.classList.toggle('split-mode', state.splitMode);
    el.btnSplitToggle.setAttribute('aria-pressed', String(state.splitMode));
    try { localStorage.setItem(STORAGE_SPLIT, state.splitMode ? '1' : '0'); } catch {}
  }

  function toggleFullscreen() {
    if (!document.fullscreenElement) {
      document.documentElement.requestFullscreen?.().catch(() => toast('フルスクリーン切替に失敗しました'));
    } else {
      document.exitFullscreen?.();
    }
  }

  function registerPwa() {
    if ('serviceWorker' in navigator && (location.protocol === 'https:' || location.hostname === 'localhost' || location.hostname === '127.0.0.1')) {
      navigator.serviceWorker.register('?pwa=sw', { scope: './' }).catch(() => {});
    }
    window.addEventListener('beforeinstallprompt', (e) => {
      e.preventDefault();
      state.deferredInstallPrompt = e;
      el.btnInstallPwa.hidden = false;
    });
    el.btnInstallPwa.addEventListener('click', async () => {
      if (!state.deferredInstallPrompt) return;
      state.deferredInstallPrompt.prompt();
      await state.deferredInstallPrompt.userChoice;
      state.deferredInstallPrompt = null;
      el.btnInstallPwa.hidden = true;
    });
  }

  // ==========================================================================
  // Sidebar & Account UI Rendering
  // ==========================================================================
  function folderIconSvg(role) {
    switch (role) {
      case 'inbox': return '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="22 12 16 12 14 15 10 15 8 12 2 12"/><path d="M5.45 5.11L2 12v6a2 2 0 002 2h16a2 2 0 002-2v-6l-3.45-6.89A2 2 0 0016.76 4H7.24a2 2 0 00-1.79 1.11z"/></svg>';
      case 'sent': return '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><line x1="22" y1="2" x2="11" y2="13"/><polygon points="22 2 15 22 11 13 2 9 22 2"/></svg>';
      case 'drafts': return '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M14 2H6a2 2 0 00-2 2v16a2 2 0 002 2h12a2 2 0 002-2V8z"/><polyline points="14 2 14 8 20 8"/></svg>';
      case 'junk': return '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polygon points="7.86 2 16.14 2 22 7.86 22 16.14 16.14 22 7.86 22 2 16.14 2 7.86 7.86 2"/><line x1="12" y1="8" x2="12" y2="12"/><line x1="12" y1="16" x2="12.01" y2="16"/></svg>';
      case 'trash': return '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M3 6h18M8 6V4h8v2m-9 0l1 14h8l1-14"/></svg>';
      case 'archive': return '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="21 8 21 21 3 21 3 8"/><rect x="1" y="3" width="22" height="5"/></svg>';
      default: return '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M22 19a2 2 0 01-2 2H4a2 2 0 01-2-2V5a2 2 0 012-2h5l2 3h9a2 2 0 012 2z"/></svg>';
    }
  }

  function renderAccountUi() {
    const acct = activeAccount();
    if (!acct) {
      el.headerAvatar.textContent = '+';
      el.headerAvatar.style.background = '#0b57d0';
      el.headerEmail.textContent = '接続';
      el.btnCopyHeaderEmail.hidden = true;
      el.btnCopyHeaderEmail.removeAttribute('data-copy-email');
      el.popAvatar.textContent = '?';
      el.popAvatar.style.background = '#0b57d0';
      el.popName.textContent = 'アカウント未接続';
      el.popEmail.textContent = '「アカウントを追加」から接続できます';
      el.popServer.textContent = '';
      el.btnCopyPopEmail.hidden = true;
      el.btnCopyPopEmail.removeAttribute('data-copy-email');
      el.btnEditAccount.hidden = true;
      el.btnRemoveAccount.hidden = true;
      el.popoverAccountList.innerHTML = '';
      return;
    }

    const color = avatarColor(acct.user);
    const init = avatarInitial(acct.displayName || acct.user);
    el.headerAvatar.textContent = init;
    el.headerAvatar.style.background = color;
    el.headerEmail.textContent = acct.user;
    el.btnCopyHeaderEmail.hidden = false;
    el.btnCopyHeaderEmail.dataset.copyEmail = acct.user;
    el.btnCopyHeaderEmail.title = `${acct.user} をコピー`;
    el.btnCopyHeaderEmail.setAttribute('aria-label', `${acct.user} をコピー`);
    el.popAvatar.textContent = init;
    el.popAvatar.style.background = color;
    el.popName.textContent = acct.displayName || acct.user.split('@')[0];
    el.popEmail.textContent = acct.user;
    el.btnCopyPopEmail.hidden = false;
    el.btnCopyPopEmail.dataset.copyEmail = acct.user;
    el.btnCopyPopEmail.title = `${acct.user} をコピー`;
    el.btnCopyPopEmail.setAttribute('aria-label', `${acct.user} をコピー`);
    const hostLabel = acct.resolvedHost || acct.imapHost || 'PTR自動解決';
    el.popServer.textContent = `IMAP/SMTP: ${hostLabel}`;
    el.btnEditAccount.hidden = false;
    el.btnRemoveAccount.hidden = false;

    if (state.accounts.length <= 1) {
      el.popoverAccountList.innerHTML = '';
      return;
    }

    el.popoverAccountList.innerHTML = state.accounts.map((a, idx) => {
      const isActive = a.id === state.activeId;
      const bg = avatarColor(a.user);
      const label = esc(a.displayName || a.user.split('@')[0]);
      const kbdHint = idx < 9 ? `<kbd class="acct-kbd" aria-hidden="true">${idx + 1}</kbd>` : '';
      const kbdTitle = idx < 9 ? ` title="ショートカット: ${idx + 1}"` : '';
      return `<div class="acct-item-row ${isActive ? 'active' : ''}">
        <button type="button" class="acct-item ${isActive ? 'active' : ''}" data-switch-account="${esc(a.id)}"${kbdTitle}>
          <span class="avatar" style="background:${bg}">${esc(avatarInitial(a.displayName || a.user))}</span>
          <span class="acct-meta">
            <span class="acct-name" style="display:block">${label}</span>
            <span class="acct-email" style="display:block">${esc(a.user)}</span>
          </span>
          ${isActive ? '<span style="font-size:0.75rem;font-weight:700;color:var(--accent)">使用中</span>' : ''}
          ${kbdHint}
        </button>
        ${copyBtnHtml(a.user)}
      </div>`;
    }).join('');
  }

  function renderFolders() {
    const sys = state.folders.filter((f) => f.role !== 'custom' && f.selectable);
    const custom = state.folders.filter((f) => f.role === 'custom' && f.selectable);

    const renderItem = (f) => {
      const active = f.name === state.currentFolder && state.filter !== 'flagged_virtual';
      const countText = f.unseen > 0 ? String(f.unseen) : (f.role === 'drafts' && f.messages > 0 ? String(f.messages) : '');
      return `<li>
        <button type="button" class="folder-btn" data-folder="${esc(f.name)}" aria-current="${active ? 'page' : 'false'}">
          ${folderIconSvg(f.role)}
          <span class="folder-label">${esc(f.displayName)}</span>
          ${countText ? `<span class="folder-badge">${esc(countText)}</span>` : ''}
        </button>
      </li>`;
    };

    // Add Gmail-style "スター付き" virtual shortcut under Inbox
    const inboxItem = sys.find((f) => f.role === 'inbox');
    const restSys = sys.filter((f) => f.role !== 'inbox');
    let sysHtml = '';
    if (inboxItem) sysHtml += renderItem(inboxItem);
    const starredActive = state.filter === 'flagged_virtual';
    sysHtml += `<li>
      <button type="button" class="folder-btn" data-virtual="starred" aria-current="${starredActive ? 'page' : 'false'}">
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polygon points="12 2 15.09 8.26 22 9.27 17 14.14 18.18 21.02 12 17.77 5.82 21.02 7 14.14 2 9.27 8.91 8.26 12 2"/></svg>
        <span class="folder-label">スター付き</span>
      </button>
    </li>`;
    sysHtml += restSys.map(renderItem).join('');

    el.systemFolderList.innerHTML = sysHtml;
    el.customFolderList.innerHTML = custom.length
      ? custom.map(renderItem).join('')
      : '<li style="padding:6px 14px;font-size:0.8rem;color:var(--ink-muted)">カスタムフォルダなし</li>';

    // Update page title with unread inbox count like Gmail
    const unread = inboxItem ? inboxItem.unseen : 0;
    document.title = unread > 0 ? `受信トレイ (${unread}) — NeonMail` : 'NeonMail — モダンWebメール';

    // Quota bar
    if (state.quota && state.quota.limitBytes > 0) {
      el.quotaBox.hidden = false;
      const pct = Math.min(100, Number(state.quota.percent) || 0);
      el.quotaPercent.textContent = `${pct}%`;
      el.quotaFill.style.width = `${pct}%`;
      el.quotaBar.setAttribute('aria-valuenow', String(Math.round(pct)));
      el.quotaText.textContent = `${formatBytes(state.quota.usedBytes)} / ${formatBytes(state.quota.limitBytes)} 使用中`;
    } else {
      el.quotaBox.hidden = true;
    }
  }

  function updateBulkToolbar() {
    const count = state.selectedUids.size;
    el.bulkActions.hidden = count === 0;
    const allSelected = state.messages.length > 0 && state.messages.every((m) => state.selectedUids.has(m.uid));
    el.chkSelectAll.checked = allSelected;
    el.chkSelectAll.indeterminate = count > 0 && !allSelected;
  }

  function renderMailList() {
    const acct = activeAccount();
    if (!acct) {
      el.paginationInfo.textContent = '未接続';
      el.activeFolderMeta.textContent = '';
      el.btnPrevPage.disabled = true;
      el.btnNextPage.disabled = true;
      updateBulkToolbar();
      return;
    }

    const start = state.total === 0 ? 0 : (state.page - 1) * PAGE_SIZE + 1;
    const end = Math.min(state.total, state.page * PAGE_SIZE);
    el.paginationInfo.textContent = state.total > 0 ? `${start}–${end} / ${state.total}件` : '0件';
    el.btnPrevPage.disabled = state.page <= 1;
    el.btnNextPage.disabled = end >= state.total;

    const folderObj = state.folders.find((f) => f.name === state.currentFolder);
    const folderLabel = state.filter === 'flagged_virtual' ? 'スター付き' : (folderObj?.displayName || state.currentFolder);
    el.activeFolderMeta.textContent = state.query ? `${folderLabel} ・ 検索: 「${state.query}」` : folderLabel;

    if (state.messages.length === 0) {
      el.mailList.innerHTML = `<div class="empty-state">
        <div class="empty-icon" aria-hidden="true">
          <svg width="26" height="26" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polyline points="22 12 16 12 14 15 10 15 8 12 2 12"/><path d="M5.45 5.11L2 12v6a2 2 0 002 2h16a2 2 0 002-2v-6l-3.45-6.89A2 2 0 0016.76 4H7.24a2 2 0 00-1.79 1.11z"/></svg>
        </div>
        <h2>メールがありません</h2>
        <p>${state.query ? '検索条件に一致するメールが見つかりませんでした。' : 'このフォルダに表示するメッセージはありません。'}</p>
      </div>`;
      updateBulkToolbar();
      return;
    }

    const isSentFolder = folderObj?.role === 'sent' || folderObj?.role === 'drafts';
    el.mailList.innerHTML = `<div role="list" aria-label="メッセージ一覧">` + state.messages.map((m, idx) => {
      const checked = state.selectedUids.has(m.uid);
      const isFocused = idx === state.focusedIndex;
      const isOpen = m.uid === state.openUid;
      const who = isSentFolder ? (m.toText ? `宛先: ${m.toText}` : '(宛先なし)') : (m.fromName || m.fromEmail || '(不明)');
      const dateStr = formatListDate(m.timestamp, m.date);
      const classes = [
        'mail-row',
        m.seen ? '' : 'unread',
        checked ? 'selected' : '',
        isFocused ? 'focused' : '',
        isOpen ? 'active-open' : '',
      ].filter(Boolean).join(' ');

      return `<div class="${classes}" role="listitem" data-uid="${m.uid}" data-index="${idx}" tabindex="0">
        <label class="row-check-wrap" data-stop="1">
          <input type="checkbox" class="row-check" data-check-uid="${m.uid}" ${checked ? 'checked' : ''} aria-label="${esc(m.subject)} を選択">
        </label>
        <button type="button" class="row-star-btn ${m.flagged ? 'starred' : ''}" data-star-uid="${m.uid}" data-stop="1" aria-label="スター切替" aria-pressed="${m.flagged}">
          <svg viewBox="0 0 24 24" fill="${m.flagged ? 'currentColor' : 'none'}" stroke="currentColor" stroke-width="2"><polygon points="12 2 15.09 8.26 22 9.27 17 14.14 18.18 21.02 12 17.77 5.82 21.02 7 14.14 2 9.27 8.91 8.26 12 2"/></svg>
        </button>
        <span class="mail-sender" title="${esc(who)}">${esc(who)}</span>
        <span class="mail-main-cell">
          <span class="mail-subject">${esc(m.subject)}</span>
          ${m.hasAttachments ? '<span class="mail-att-icon" title="添付ファイルあり" aria-label="添付ファイルあり"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M21.44 11.05l-9.19 9.19a6 6 0 01-8.49-8.49l9.19-9.19a4 4 0 015.66 5.66l-9.2 9.19a2 2 0 01-2.83-2.83l8.49-8.48"/></svg></span>' : ''}
        </span>
        <span class="mail-meta-right">
          <span class="mail-date">${esc(dateStr)}</span>
          <span class="row-quick-actions" data-stop="1">
            <button type="button" class="icon-btn" style="width:32px;height:32px" data-quick-seen="${m.uid}" aria-label="${m.seen ? '未読にする' : '既読にする'}" title="${m.seen ? '未読にする' : '既読にする'}">
              <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="2" y="4" width="20" height="16" rx="2"/><path d="M2 7l10 6 10-6"/></svg>
            </button>
            <button type="button" class="icon-btn" style="width:32px;height:32px" data-quick-delete="${m.uid}" aria-label="削除" title="削除">
              <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M3 6h18M8 6V4h8v2m-9 0l1 14h8l1-14"/></svg>
            </button>
          </span>
        </span>
      </div>`;
    }).join('') + `</div>`;

    updateBulkToolbar();
  }

  function buildSandboxedEmailHtml(sanitizedHtml, allowRemote) {
    let content = sanitizedHtml;
    if (allowRemote) {
      const doc = new DOMParser().parseFromString(sanitizedHtml, 'text/html');
      doc.querySelectorAll('img[data-remote-src]').forEach((img) => {
        const src = img.getAttribute('data-remote-src');
        if (src && /^https?:\/\//i.test(src)) {
          img.setAttribute('src', src);
        }
      });
      content = doc.head.innerHTML + doc.body.innerHTML;
    }
    const cspImg = allowRemote ? 'data: https: http:' : 'data:';
    return `<!DOCTYPE html><html lang="ja"><head><meta charset="UTF-8"><meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'none'; style-src 'unsafe-inline'; img-src ${cspImg};"><meta name="referrer" content="no-referrer"><base target="_blank"><style>
      body{margin:16px;font-family:-apple-system,BlinkMacSystemFont,"Hiragino Sans","Yu Gothic UI",sans-serif;font-size:14px;line-height:1.68;color:#1f1f1f;background:#ffffff;word-break:break-word;overflow-wrap:anywhere;}
      img{max-width:100%;height:auto;}
      pre,code{white-space:pre-wrap;word-break:break-word;max-width:100%;}
      table{max-width:100%!important;}
      a{color:#0b57d0;}
      blockquote{margin:8px 0;padding-left:12px;border-left:3px solid #cbd5e1;color:#475569;}
    </style></head><body>${content}</body></html>`;
  }

  function renderReader() {
    const msg = state.openMessage;
    if (!msg) {
      el.mainPane.classList.remove('has-open-message');
      el.readerBody.innerHTML = '';
      return;
    }

    el.mainPane.classList.add('has-open-message');
    el.btnReaderStar.style.color = msg.flagged ? 'var(--star-active)' : '';
    el.btnReaderHeaders.setAttribute('aria-pressed', String(state.showRawHeaders));

    const from0 = msg.from?.[0] || { name: '(不明)', email: '' };
    const formatAddrHtml = (list) => (list || []).map((a) => {
      const label = a.email && a.name && a.name !== a.email
        ? `${esc(a.name)} &lt;${esc(a.email)}&gt;`
        : esc(a.email || a.name);
      return `<span class="addr-item"><span>${label}</span>${a.email ? copyBtnHtml(a.email) : ''}</span>`;
    }).join(', ');
    const toHtml = formatAddrHtml(msg.to);
    const ccHtml = formatAddrHtml(msg.cc);

    let html = `
      <div class="reader-subject-row">
        <h2 class="reader-subject">${esc(msg.subject)}</h2>
      </div>
      <div class="reader-header-card">
        <span class="avatar" style="width:40px;height:40px;font-size:1rem;background:${avatarColor(from0.email || from0.name)}">${esc(avatarInitial(from0.name || from0.email))}</span>
        <div class="reader-sender-info">
          <div class="reader-sender-line">
            <span class="reader-sender-name">${esc(from0.name || from0.email)}</span>
            ${from0.email ? `<span class="addr-item"><span class="reader-sender-email">&lt;${esc(from0.email)}&gt;</span>${copyBtnHtml(from0.email)}</span>` : ''}
            <span class="reader-date">${esc(formatFullDate(msg.timestamp, msg.date))}</span>
          </div>
          ${toHtml ? `<div class="reader-recipients">宛先: ${toHtml}</div>` : ''}
          ${ccHtml ? `<div class="reader-recipients">Cc: ${ccHtml}</div>` : ''}
        </div>
      </div>`;

    if (msg.html && msg.hasRemoteImages && !state.showRemoteImages) {
      html += `<div class="remote-img-banner">
        <span>プライバシー保護のため、外部画像（トラッキングピクセル等）の読み込みをブロックしています。</span>
        <button type="button" class="btn btn-sm" id="btn-show-remote-images">外部画像を表示</button>
      </div>`;
    }

    if (msg.html) {
      html += `<iframe class="mail-body-frame" id="mail-html-iframe" title="メール本文" sandbox="allow-popups allow-popups-to-escape-sandbox" referrerpolicy="no-referrer" style="height:60vh"></iframe>`;
    } else {
      html += `<pre class="mail-body-text">${linkifyPlainText(msg.text || '(本文なし)')}</pre>`;
    }

    if (msg.attachments && msg.attachments.length > 0) {
      html += `<section class="attachments-section" aria-label="添付ファイル">
        <h3 class="attachments-title">添付ファイル (${msg.attachments.length})</h3>
        <div class="attachments-grid">
          ${msg.attachments.map((att) => `
            <button type="button" class="att-chip" data-download-att="${att.index}">
              <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M21 15v4a2 2 0 01-2 2H5a2 2 0 01-2-2v-4"/><polyline points="7 10 12 15 17 10"/><line x1="12" y1="15" x2="12" y2="3"/></svg>
              <span class="att-name" title="${esc(att.filename)}">${esc(att.filename)}</span>
              <span class="att-size">${esc(formatBytes(att.size))}</span>
            </button>
          `).join('')}
        </div>
      </section>`;
    }

    html += `<div class="reader-reply-bar">
      <button type="button" class="btn btn-sm" id="btn-reply">返信 (r)</button>
      <button type="button" class="btn btn-sm" id="btn-reply-all">全員に返信 (a)</button>
      <button type="button" class="btn btn-sm" id="btn-forward">転送 (f)</button>
    </div>`;

    if (state.showRawHeaders && msg.rawHeaders) {
      html += `<pre class="raw-headers-box">${esc(msg.rawHeaders)}</pre>`;
    }

    el.readerBody.innerHTML = html;

    if (msg.html) {
      const iframe = $('mail-html-iframe');
      if (iframe) {
        iframe.srcdoc = buildSandboxedEmailHtml(msg.html, state.showRemoteImages);
      }
      const remoteBtn = $('btn-show-remote-images');
      if (remoteBtn) {
        remoteBtn.addEventListener('click', () => {
          state.showRemoteImages = true;
          renderReader();
        });
      }
    }

    $('btn-reply')?.addEventListener('click', () => openReplyCompose('reply'));
    $('btn-reply-all')?.addEventListener('click', () => openReplyCompose('replyAll'));
    $('btn-forward')?.addEventListener('click', () => openReplyCompose('forward'));
    el.readerBody.querySelectorAll('[data-download-att]').forEach((btn) => {
      btn.addEventListener('click', () => downloadAttachment(Number(btn.dataset.downloadAtt)));
    });
    el.readerBody.querySelectorAll('[data-compose-to]').forEach((a) => {
      a.addEventListener('click', (e) => {
        e.preventDefault();
        openCompose({ to: a.dataset.composeTo });
      });
    });
  }

  // ==========================================================================
  // Mail Data Operations
  // ==========================================================================
  function setSyncing(flag) {
    state.syncCount = Math.max(0, state.syncCount + (flag ? 1 : -1));
    el.syncDot.classList.toggle('syncing', state.syncCount > 0);
  }

  function applySessionData(data) {
    state.folders = data.folders || [];
    state.quota = data.quota || null;
    state.currentFolder = data.initialList?.folder || 'INBOX';
    state.messages = data.initialList?.messages || [];
    state.total = data.initialList?.total || 0;
    state.page = 1;
    const curFolderObj = state.folders.find((f) => f.name === state.currentFolder);
    state.lastSyncStatus = curFolderObj
      ? { messages: curFolderObj.messages, unseen: curFolderObj.unseen, uidnext: curFolderObj.uidnext }
      : null;
    state.lastSyncAt = Date.now();
    renderFolders();
    renderMailList();
    startPolling();
  }

  async function loadAccountSession(acct, preloaded = null) {
    const seq = ++state.sessionSeq;
    state.listSeq++;
    state.msgSeq++;
    state.selectedUids.clear();
    state.openMessage = null;
    state.openUid = null;
    state.focusedIndex = -1;
    state.query = '';
    el.searchInput.value = '';
    el.btnSearchClear.hidden = true;
    state.filter = 'all';
    updateFilterChips();
    renderReader();
    renderAccountUi();

    if (preloaded) {
      applySessionData(preloaded);
      return;
    }

    el.mailList.innerHTML = '<div class="empty-state"><div class="spinner"></div><p>メールを読み込んでいます...</p></div>';
    setSyncing(true);
    try {
      const data = await apiCall('connect', buildAuthPayload(acct));
      if (seq !== state.sessionSeq) return;
      if (data.server?.imapHost && !acct.imapHost) {
        acct.resolvedHost = data.server.imapHost;
        saveAccounts();
      }
      renderAccountUi();
      applySessionData(data);
    } catch (err) {
      if (seq !== state.sessionSeq) return;
      toast(`接続エラー: ${err.message}`, 5000);
      openConnectModal(acct, err.message);
    } finally {
      setSyncing(false);
    }
  }

  async function fetchMessages(opts = {}) {
    const acct = activeAccount();
    if (!acct) return;
    const sSeq = state.sessionSeq;
    const lSeq = ++state.listSeq;
    if (opts.silent !== true) {
      el.mailList.innerHTML = '<div class="empty-state"><div class="spinner"></div><p>読み込み中...</p></div>';
    }
    setSyncing(true);
    try {
      const apiFilter = state.filter === 'flagged_virtual' ? 'flagged' : state.filter;
      const data = await apiCall('list', buildAuthPayload(acct, {
        folder: state.currentFolder,
        page: state.page,
        limit: PAGE_SIZE,
        filter: apiFilter,
        query: state.query,
      }));
      if (sSeq !== state.sessionSeq || lSeq !== state.listSeq) return;
      state.messages = data.messages || [];
      state.total = data.total || 0;
      state.selectedUids.clear();
      if (data.status) {
        state.lastSyncStatus = data.status;
        const fObj = state.folders.find((f) => f.name === state.currentFolder);
        if (fObj) {
          fObj.messages = data.status.messages;
          fObj.unseen = data.status.unseen;
          fObj.uidnext = data.status.uidnext;
        }
      }
      state.lastSyncAt = Date.now();
      renderFolders();
      renderMailList();
    } catch (err) {
      if (sSeq !== state.sessionSeq || lSeq !== state.listSeq) return;
      toast(`メール一覧の取得に失敗: ${err.message}`, 4500);
    } finally {
      setSyncing(false);
    }
  }

  async function refreshAll(silent = false) {
    const acct = activeAccount();
    if (!acct) return;
    const sSeq = state.sessionSeq;
    const lSeq = ++state.listSeq;
    setSyncing(true);
    try {
      const apiFilter = state.filter === 'flagged_virtual' ? 'flagged' : state.filter;
      const data = await apiCall('sync', buildAuthPayload(acct, {
        folder: state.currentFolder,
        page: state.page,
        limit: PAGE_SIZE,
        filter: apiFilter,
        query: state.query,
        force: true,
      }));
      if (sSeq !== state.sessionSeq || lSeq !== state.listSeq) return;
      if (data.folders) state.folders = data.folders;
      if (data.quota !== undefined) state.quota = data.quota;
      if (data.list) {
        state.messages = data.list.messages || [];
        state.total = data.list.total || 0;
      }
      if (data.folderStatus) state.lastSyncStatus = data.folderStatus;
      state.lastSyncAt = Date.now();
      renderFolders();
      renderMailList();
      if (!silent) toast('最新メールに更新しました');
    } catch (err) {
      if (sSeq !== state.sessionSeq || lSeq !== state.listSeq) return;
      if (!silent) toast(`更新に失敗しました: ${err.message}`, 4500);
    } finally {
      setSyncing(false);
    }
  }

  /**
   * Atomic single-connection sync triggered when returning to the tab/window or on periodic poll.
   */
  async function checkForNewMail(reason = 'auto') {
    const acct = activeAccount();
    if (!acct) return;
    if (state.isCheckingSync) {
      // Queue one follow-up sync instead of dropping a tab-return trigger
      if (reason === 'visibility' || reason === 'focus' || reason === 'force' || reason === 'online') {
        state.pendingSync = true;
      }
      return;
    }

    const now = Date.now();
    const bypassCooldown = reason === 'force' || reason === 'online' || (reason === 'visibility' && state.wasHidden);
    if (!bypassCooldown && now - state.lastSyncAt < MIN_AUTO_SYNC_MS) return;
    if (reason === 'visibility') state.wasHidden = false;

    const sSeq = state.sessionSeq;
    const folderAtStart = state.currentFolder;
    const prev = state.lastSyncStatus;
    const inboxObj = findFolderByRole('inbox');
    const prevInboxUnseen = inboxObj ? inboxObj.unseen : null;
    const apiFilter = state.filter === 'flagged_virtual' ? 'flagged' : state.filter;

    state.isCheckingSync = true;
    setSyncing(true);
    try {
      const data = await apiCall('sync', buildAuthPayload(acct, {
        folder: folderAtStart,
        page: state.page,
        limit: PAGE_SIZE,
        filter: apiFilter,
        query: state.query,
        knownUidnext: prev ? prev.uidnext : null,
        knownMessages: prev ? prev.messages : null,
        knownUnseen: prev ? prev.unseen : null,
        knownInboxUnseen: prevInboxUnseen,
      }));
      if (sSeq !== state.sessionSeq || folderAtStart !== state.currentFolder) return;

      state.lastSyncAt = Date.now();
      const cur = data.folderStatus;

      if (data.changed) {
        const hadNew = prev && cur && cur.uidnext > prev.uidnext;
        const inboxNew = prevInboxUnseen !== null && data.inboxStatus && data.inboxStatus.unseen > prevInboxUnseen;
        if (data.folders) state.folders = data.folders;
        if (data.quota !== undefined) state.quota = data.quota;
        if (data.list) {
          state.messages = data.list.messages || [];
          state.total = data.list.total || 0;
        }
        if (cur) state.lastSyncStatus = cur;
        renderFolders();
        renderMailList();
        if (hadNew || inboxNew) {
          toast('新しいメールを受信しました');
        }
      } else if (cur) {
        state.lastSyncStatus = cur;
      }
    } catch {
      // Do not advance lastSyncStatus on failure so the next check retries cleanly
    } finally {
      state.isCheckingSync = false;
      setSyncing(false);
      if (state.pendingSync) {
        state.pendingSync = false;
        setTimeout(() => checkForNewMail('force'), 200);
      }
    }
  }

  function startPolling() {
    if (state.pollTimer) clearInterval(state.pollTimer);
    state.pollTimer = setInterval(() => {
      if (document.visibilityState === 'visible') {
        checkForNewMail('poll');
      }
    }, POLL_INTERVAL_MS);
  }

  async function openMessageByUid(uid) {
    const acct = activeAccount();
    if (!acct || !uid) return;
    const sSeq = state.sessionSeq;
    const mSeq = ++state.msgSeq;
    state.openUid = uid;
    state.showRawHeaders = false;
    state.showRemoteImages = false;
    el.mainPane.classList.add('has-open-message');
    el.readerBody.innerHTML = '<div class="empty-state"><div class="spinner"></div><p>メールを読み込んでいます...</p></div>';
    renderMailList();

    try {
      const data = await apiCall('message', buildAuthPayload(acct, {
        folder: state.currentFolder,
        uid,
        markSeen: true,
      }));
      if (sSeq !== state.sessionSeq || mSeq !== state.msgSeq) return;
      state.openMessage = data.message;
      // Reflect read status locally immediately
      const row = state.messages.find((m) => m.uid === uid);
      if (row && !row.seen) {
        row.seen = true;
        const fObj = state.folders.find((f) => f.name === state.currentFolder);
        if (fObj && fObj.unseen > 0) fObj.unseen--;
        renderFolders();
        renderMailList();
      }
      renderReader();
    } catch (err) {
      if (sSeq !== state.sessionSeq || mSeq !== state.msgSeq) return;
      toast(`メールの読み込みに失敗: ${err.message}`, 4500);
      closeReader();
    }
  }

  function closeReader() {
    state.openMessage = null;
    state.openUid = null;
    renderReader();
    renderMailList();
  }

  async function downloadAttachment(partIndex) {
    const acct = activeAccount();
    const msg = state.openMessage;
    if (!acct || !msg) return;
    const att = msg.attachments?.[partIndex];
    toast(`${att?.filename || '添付ファイル'} をダウンロード中...`);
    try {
      const res = await fetch('?api=attachment', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(buildAuthPayload(acct, {
          folder: msg.folder || state.currentFolder,
          uid: msg.uid,
          partIndex,
        })),
      });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const blob = await res.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = att?.filename || 'attachment';
      document.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 5000);
    } catch (err) {
      toast(`ダウンロードに失敗: ${err.message}`, 4500);
    }
  }

  async function runFlagAction(uids, flagAction) {
    const acct = activeAccount();
    if (!acct || !uids.length) return;
    try {
      await apiCall('flags', buildAuthPayload(acct, {
        folder: state.currentFolder,
        uids,
        flagAction,
      }));
      uids.forEach((uid) => {
        const m = state.messages.find((x) => x.uid === uid);
        if (m) {
          if (flagAction === 'seen') m.seen = true;
          if (flagAction === 'unseen') m.seen = false;
          if (flagAction === 'flag') m.flagged = true;
          if (flagAction === 'unflag') m.flagged = false;
        }
        if (state.openMessage && state.openMessage.uid === uid) {
          if (flagAction === 'flag') state.openMessage.flagged = true;
          if (flagAction === 'unflag') state.openMessage.flagged = false;
          if (flagAction === 'unseen') state.openMessage.seen = false;
        }
      });
      renderMailList();
      if (state.openMessage) renderReader();
      // Refresh unread badges silently
      apiCall('folders', buildAuthPayload(acct)).then((d) => {
        state.folders = d.folders || state.folders;
        renderFolders();
      }).catch(() => {});
    } catch (err) {
      toast(`操作に失敗しました: ${err.message}`, 4500);
    }
  }

  async function runDelete(uids) {
    const acct = activeAccount();
    if (!acct || !uids.length) return;
    const trash = findFolderByRole('trash');
    const inTrash = trash && trash.name === state.currentFolder;
    if (inTrash && !window.confirm(`選択した ${uids.length} 件のメールをゴミ箱から完全に削除しますか？`)) {
      return;
    }
    try {
      await apiCall('delete', buildAuthPayload(acct, {
        folder: state.currentFolder,
        uids,
        permanent: Boolean(inTrash),
        trashFolder: trash?.name || '',
      }));
      toast(inTrash ? `${uids.length}件を完全に削除しました` : `${uids.length}件をゴミ箱へ移動しました`);
      if (state.openUid && uids.includes(state.openUid)) closeReader();
      await refreshAll(true);
    } catch (err) {
      toast(`削除に失敗しました: ${err.message}`, 4500);
    }
  }

  function openMoveModal(uids) {
    if (!uids.length) return;
    state.moveTargetUids = [...uids];
    const selectable = state.folders.filter((f) => f.selectable && f.name !== state.currentFolder);
    el.moveFolderOptions.innerHTML = selectable.map((f) => `
      <button type="button" class="folder-btn" data-move-dest="${esc(f.name)}">
        ${folderIconSvg(f.role)}
        <span class="folder-label">${esc(f.displayName)}</span>
      </button>
    `).join('') || '<p style="color:var(--ink-muted)">移動先のフォルダがありません。</p>';
    el.moveModal.classList.add('open');
  }

  async function runMove(targetFolder) {
    const acct = activeAccount();
    const uids = state.moveTargetUids;
    el.moveModal.classList.remove('open');
    if (!acct || !uids.length || !targetFolder) return;
    try {
      await apiCall('move', buildAuthPayload(acct, {
        folder: state.currentFolder,
        uids,
        targetFolder,
      }));
      toast(`${uids.length}件を移動しました`);
      if (state.openUid && uids.includes(state.openUid)) closeReader();
      await refreshAll(true);
    } catch (err) {
      toast(`移動に失敗しました: ${err.message}`, 4500);
    }
  }

  // ==========================================================================
  // Connection Dialog & PTR Auto-Discovery
  // ==========================================================================
  function openConnectModal(prefill = null, errorMessage = '') {
    state.editingAccountId = prefill?.id || null;
    el.connectModalTitle.textContent = state.editingAccountId ? 'アカウント接続設定を編集' : 'メールアカウントに接続';
    el.inpUser.value = prefill?.user || '';
    el.inpPassword.value = prefill?.password || '';
    el.inpPassword.type = 'password';
    el.btnTogglePw.setAttribute('aria-pressed', 'false');
    el.btnTogglePw.setAttribute('aria-label', 'パスワードを表示');
    el.inpDisplayName.value = prefill?.displayName || '';
    el.inpImapHost.value = prefill?.imapHostExplicit ? (prefill.imapHost || '') : '';
    el.inpImapPort.value = String(prefill?.imapPort || 993);
    el.inpImapEnc.value = prefill?.imapEnc || 'ssl';
    el.inpSmtpHost.value = prefill?.smtpHostExplicit ? (prefill.smtpHost || '') : '';
    el.inpSmtpPort.value = String(prefill?.smtpPort || 465);
    el.inpSmtpEnc.value = prefill?.smtpEnc || 'ssl';
    el.inpVerifyPeer.checked = prefill ? prefill.verifyPeer !== false : true;
    el.advancedDetails.open = Boolean(prefill?.imapHostExplicit || prefill?.smtpHostExplicit);
    el.ptrStatusText.textContent = prefill?.resolvedHost
      ? `自動解決サーバー: ${prefill.resolvedHost}`
      : 'サーバー未指定時はドメインのIP逆引きPTRレコードを自動使用します';

    if (errorMessage) {
      el.connectError.textContent = errorMessage;
      el.connectError.classList.add('show');
    } else {
      el.connectError.textContent = '';
      el.connectError.classList.remove('show');
    }

    el.connectModal.classList.add('open');
    closeAccountPopover();
    setTimeout(() => el.inpUser.focus(), 40);
  }

  function closeConnectModal() {
    el.connectModal.classList.remove('open');
  }

  async function previewPtrForEmail() {
    const email = el.inpUser.value.trim();
    if (!email.includes('@')) {
      el.ptrStatusText.textContent = 'メールアドレス（user@domain）を入力してから確認してください';
      return;
    }
    el.ptrStatusText.textContent = 'ドメインIPと逆引きPTRレコードを確認中...';
    try {
      const data = await apiCall('resolve', { email });
      const r = data.resolved;
      if (r.ptr) {
        el.ptrStatusText.innerHTML = `PTR検出: <code>${esc(r.domain)}</code> (${esc(r.ip)}) → <code>${esc(r.ptr)}</code>`;
      } else if (r.source === 'gethostname') {
        el.ptrStatusText.innerHTML = `IP不明 → サーバーホスト名取得 (gethostname): <code>${esc(r.host)}</code>${r.ip ? ` (${esc(r.ip)})` : ''}`;
      } else {
        el.ptrStatusText.innerHTML = `PTRなし (${esc(r.ip || 'IP不明')}) → フォールバック: <code>${esc(r.host)}</code>`;
      }
    } catch (err) {
      el.ptrStatusText.textContent = `解決エラー: ${err.message}`;
    }
  }

  async function submitConnectForm(e) {
    e.preventDefault();
    const user = el.inpUser.value.trim();
    const password = el.inpPassword.value;
    if (!user || !password) {
      el.connectError.textContent = 'メールアドレスとパスワードを入力してください。';
      el.connectError.classList.add('show');
      return;
    }

    const imapHostVal = el.inpImapHost.value.trim();
    const smtpHostVal = el.inpSmtpHost.value.trim();
    const candidate = {
      id: state.editingAccountId || (state.accounts.find((a) => a.user.toLowerCase() === user.toLowerCase())?.id) || `acct_${Date.now()}`,
      user,
      password,
      displayName: el.inpDisplayName.value.trim(),
      imapHost: imapHostVal,
      imapHostExplicit: imapHostVal !== '',
      imapPort: Number(el.inpImapPort.value) || 993,
      imapEnc: el.inpImapEnc.value || 'ssl',
      smtpHost: smtpHostVal,
      smtpHostExplicit: smtpHostVal !== '',
      smtpPort: Number(el.inpSmtpPort.value) || 465,
      smtpEnc: el.inpSmtpEnc.value || 'ssl',
      verifyPeer: el.inpVerifyPeer.checked,
      resolvedHost: '',
    };

    el.connectError.classList.remove('show');
    el.btnConnectSubmit.disabled = true;
    el.btnConnectSubmit.textContent = '接続中...';

    try {
      const data = await apiCall('connect', buildAuthPayload(candidate));
      candidate.resolvedHost = data.server?.imapHost || '';
      const existingIdx = state.accounts.findIndex((a) => a.id === candidate.id);
      if (existingIdx >= 0) state.accounts[existingIdx] = candidate;
      else state.accounts.push(candidate);

      state.activeId = candidate.id;
      saveAccounts();
      closeConnectModal();
      toast(`${candidate.user} に接続しました (${candidate.resolvedHost})`);
      await loadAccountSession(candidate, data);
    } catch (err) {
      el.connectError.textContent = err.message;
      el.connectError.classList.add('show');
    } finally {
      el.btnConnectSubmit.disabled = false;
      el.btnConnectSubmit.textContent = '接続して保存';
    }
  }

  // ==========================================================================
  // Compose / Reply / Forward / Draft / Send
  // ==========================================================================
  function openCompose(preset = {}) {
    if (!activeAccount()) {
      openConnectModal(null, 'メールを作成するには先にアカウントへ接続してください。');
      return;
    }
    el.composeTitle.textContent = preset.title || '新規メッセージ';
    el.cmpTo.value = preset.to || '';
    el.cmpCc.value = preset.cc || '';
    el.cmpBcc.value = preset.bcc || '';
    el.cmpSubject.value = preset.subject || '';
    el.cmpBody.value = preset.body || '';
    el.cmpCcRow.hidden = !(preset.cc);
    el.cmpBccRow.hidden = !(preset.bcc);
    state.composeAttachments = [];
    state.composeThread = {
      inReplyTo: preset.inReplyTo || '',
      references: preset.references || '',
    };
    renderComposeAttachments();
    el.composePanel.classList.remove('minimized');
    el.composePanel.classList.add('open');
    setTimeout(() => (preset.to ? el.cmpBody.focus() : el.cmpTo.focus()), 40);
  }

  function closeCompose() {
    el.composePanel.classList.remove('open', 'minimized', 'maximized');
  }

  function openReplyCompose(mode) {
    const msg = state.openMessage;
    const acct = activeAccount();
    if (!msg || !acct) return;
    const replyTarget = msg.replyTo?.[0]?.email || msg.from?.[0]?.email || '';
    const origSubj = msg.subject || '';
    const quoted = (msg.text || '').split('\n').map((l) => `> ${l}`).join('\n');
    const dateLine = formatFullDate(msg.timestamp, msg.date);
    const senderLabel = msg.from?.[0]?.name || replyTarget;

    if (mode === 'forward') {
      const fwdSubj = /^fwd?:/i.test(origSubj) ? origSubj : `Fwd: ${origSubj}`;
      openCompose({
        title: '転送',
        subject: fwdSubj,
        body: `\n\n---------- Forwarded message ---------\nFrom: ${senderLabel} <${msg.from?.[0]?.email || ''}>\nDate: ${dateLine}\nSubject: ${origSubj}\n\n${msg.text || ''}`,
      });
      return;
    }

    const reSubj = /^re:/i.test(origSubj) ? origSubj : `Re: ${origSubj}`;
    let cc = '';
    if (mode === 'replyAll') {
      const selfLower = acct.user.toLowerCase();
      const others = [...(msg.to || []), ...(msg.cc || [])]
        .map((a) => a.email)
        .filter((e) => e && e.toLowerCase() !== selfLower && e.toLowerCase() !== replyTarget.toLowerCase());
      cc = [...new Set(others)].join(', ');
    }
    const refs = [msg.references, msg.messageId].filter(Boolean).join(' ').trim();
    openCompose({
      title: mode === 'replyAll' ? '全員に返信' : '返信',
      to: replyTarget,
      cc,
      subject: reSubj,
      body: `\n\n${dateLine} ${senderLabel}:\n${quoted}`,
      inReplyTo: msg.messageId || '',
      references: refs,
    });
  }

  function renderComposeAttachments() {
    el.cmpAttachments.innerHTML = state.composeAttachments.map((att, idx) => `
      <span class="att-chip" style="padding:4px 10px">
        <span class="att-name">${esc(att.name)}</span>
        <span class="att-size">${esc(formatBytes(att.size))}</span>
        <button type="button" data-remove-att="${idx}" aria-label="${esc(att.name)} を削除" style="font-weight:700;padding:0 4px">×</button>
      </span>
    `).join('');
  }

  async function handleFileSelection(files) {
    for (const file of Array.from(files || [])) {
      if (file.size > 15 * 1024 * 1024) {
        toast(`${file.name} は15MBを超えているため添付できません`);
        continue;
      }
      const b64 = await new Promise((resolve, reject) => {
        const reader = new FileReader();
        reader.onload = () => {
          const str = String(reader.result || '');
          const comma = str.indexOf(',');
          resolve(comma >= 0 ? str.slice(comma + 1) : str);
        };
        reader.onerror = () => reject(new Error('ファイル読込失敗'));
        reader.readAsDataURL(file);
      });
      state.composeAttachments.push({
        name: file.name,
        type: file.type || 'application/octet-stream',
        size: file.size,
        data: b64,
      });
    }
    el.cmpFileInput.value = '';
    renderComposeAttachments();
  }

  async function submitSendMail(e) {
    e?.preventDefault();
    const acct = activeAccount();
    if (!acct) return;
    const to = el.cmpTo.value.trim();
    if (!to) {
      toast('宛先（To）を入力してください');
      el.cmpTo.focus();
      return;
    }

    el.btnSendMail.disabled = true;
    el.btnSendMail.textContent = '送信中...';
    try {
      const sentFolder = findFolderByRole('sent')?.name || '';
      await apiCall('send', buildAuthPayload(acct, {
        fromName: acct.displayName || '',
        to,
        cc: el.cmpCc.value.trim(),
        bcc: el.cmpBcc.value.trim(),
        subject: el.cmpSubject.value.trim(),
        body: el.cmpBody.value,
        inReplyTo: state.composeThread.inReplyTo,
        references: state.composeThread.references,
        attachments: state.composeAttachments,
        sentFolder,
      }));
      closeCompose();
      toast('メールを送信しました');
      setTimeout(() => checkForNewMail('force'), 1500);
    } catch (err) {
      toast(`送信エラー: ${err.message}`, 5500);
    } finally {
      el.btnSendMail.disabled = false;
      el.btnSendMail.textContent = '送信';
    }
  }

  async function saveDraftMail() {
    const acct = activeAccount();
    if (!acct) return;
    el.btnSaveDraft.disabled = true;
    try {
      const draftsFolder = findFolderByRole('drafts')?.name || '';
      await apiCall('draft', buildAuthPayload(acct, {
        fromName: acct.displayName || '',
        to: el.cmpTo.value.trim(),
        cc: el.cmpCc.value.trim(),
        bcc: el.cmpBcc.value.trim(),
        subject: el.cmpSubject.value.trim(),
        body: el.cmpBody.value,
        inReplyTo: state.composeThread.inReplyTo,
        references: state.composeThread.references,
        attachments: state.composeAttachments,
        draftsFolder,
      }));
      toast('下書きを保存しました');
      closeCompose();
      refreshAll(true);
    } catch (err) {
      toast(`下書き保存エラー: ${err.message}`, 4500);
    } finally {
      el.btnSaveDraft.disabled = false;
    }
  }

  // ==========================================================================
  // Account Popover & Navigation Helpers
  // ==========================================================================
  function toggleAccountPopover(focusItem = false) {
    const open = el.accountPopover.classList.toggle('open');
    el.btnAccountMenu.setAttribute('aria-expanded', String(open));
    if (open && focusItem) {
      const target = el.popoverAccountList.querySelector('.acct-item.active')
        || el.popoverAccountList.querySelector('[data-switch-account]')
        || el.btnAddAccount;
      target?.focus();
    } else if (!open && el.accountPopover.contains(document.activeElement)) {
      el.btnAccountMenu.focus();
    }
  }
  function closeAccountPopover() {
    const hadFocus = el.accountPopover.contains(document.activeElement);
    el.accountPopover.classList.remove('open');
    el.btnAccountMenu.setAttribute('aria-expanded', 'false');
    if (hadFocus) el.btnAccountMenu.focus();
  }
  function switchAccount(acct) {
    if (!acct) return;
    if (acct.id !== state.activeId) {
      state.activeId = acct.id;
      saveAccounts();
      closeAccountPopover();
      toast(`${acct.user} に切り替えました`);
      loadAccountSession(acct);
    } else {
      closeAccountPopover();
    }
  }
  function cycleAccount(delta) {
    const len = state.accounts.length;
    if (len < 2) {
      toast('切り替え先の別アカウントがありません');
      return;
    }
    const curIdx = state.accounts.findIndex((a) => a.id === state.activeId);
    const baseIdx = curIdx >= 0 ? curIdx : 0;
    const nextIdx = (baseIdx + delta + len) % len;
    switchAccount(state.accounts[nextIdx]);
  }
  function switchAccountByIndex(index) {
    if (index < 0 || index >= state.accounts.length) return;
    switchAccount(state.accounts[index]);
  }
  function closeDrawer() {
    el.shell.classList.remove('drawer-open');
  }
  function updateFilterChips() {
    document.querySelectorAll('.filter-strip .chip-btn').forEach((btn) => {
      const active = (btn.dataset.filter === state.filter) || (btn.dataset.filter === 'flagged' && state.filter === 'flagged_virtual');
      btn.setAttribute('aria-pressed', String(active));
    });
  }

  function selectFolder(folderName, virtual = null) {
    closeDrawer();
    if (virtual === 'starred') {
      state.currentFolder = findFolderByRole('inbox')?.name || 'INBOX';
      state.filter = 'flagged_virtual';
    } else {
      state.currentFolder = folderName;
      if (state.filter === 'flagged_virtual') state.filter = 'all';
    }
    state.page = 1;
    state.focusedIndex = -1;
    closeReader();
    updateFilterChips();
    renderFolders();
    fetchMessages();
  }

  // ==========================================================================
  // Keyboard Shortcuts (Gmail-compatible)
  // ==========================================================================
  function isTypingTarget(target) {
    if (!target) return false;
    const tag = target.tagName;
    return tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT' || target.isContentEditable;
  }

  function handleKeydown(e) {
    // Ctrl/Cmd + Enter inside compose form sends mail
    if ((e.ctrlKey || e.metaKey) && e.key === 'Enter' && el.composePanel.classList.contains('open')) {
      e.preventDefault();
      submitSendMail();
      return;
    }

    if (e.key === 'Escape') {
      if (el.shortcutsModal.classList.contains('open')) { el.shortcutsModal.classList.remove('open'); return; }
      if (el.moveModal.classList.contains('open')) { el.moveModal.classList.remove('open'); return; }
      if (el.folderModal.classList.contains('open')) { el.folderModal.classList.remove('open'); return; }
      if (el.connectModal.classList.contains('open')) { closeConnectModal(); return; }
      if (el.accountPopover.classList.contains('open')) { closeAccountPopover(); return; }
      if (el.composePanel.classList.contains('open')) { closeCompose(); return; }
      if (state.openMessage) { closeReader(); return; }
      return;
    }

    if (e.isComposing || e.keyCode === 229) return;
    if (isTypingTarget(e.target)) return;
    if (el.connectModal.classList.contains('open') || el.moveModal.classList.contains('open') || el.folderModal.classList.contains('open')) return;
    if (e.ctrlKey || e.metaKey || e.altKey) return;

    if (el.shortcutsModal.classList.contains('open')) {
      if (e.key === '?') { e.preventDefault(); el.shortcutsModal.classList.remove('open'); }
      return;
    }

    // Handle 'g' chord navigation (g+i Inbox, g+s Starred, g+t Sent, g+d Drafts, g+a Account Menu)
    if (state.gChordActive) {
      state.gChordActive = false;
      clearTimeout(state.gChordTimer);
      const k = e.key.toLowerCase();
      if (k === 'i') { e.preventDefault(); selectFolder(findFolderByRole('inbox')?.name || 'INBOX'); return; }
      if (k === 's') { e.preventDefault(); selectFolder('INBOX', 'starred'); return; }
      if (k === 't') { const f = findFolderByRole('sent'); if (f) { e.preventDefault(); selectFolder(f.name); } return; }
      if (k === 'd') { const f = findFolderByRole('drafts'); if (f) { e.preventDefault(); selectFolder(f.name); } return; }
      if (k === 'a') { e.preventDefault(); toggleAccountPopover(true); return; }
    }

    if (e.key === 'g') {
      state.gChordActive = true;
      clearTimeout(state.gChordTimer);
      state.gChordTimer = setTimeout(() => { state.gChordActive = false; }, 1000);
      return;
    }

    if (e.key === '?') { e.preventDefault(); el.shortcutsModal.classList.toggle('open'); return; }
    if (e.key === '/') { e.preventDefault(); el.searchInput.focus(); el.searchInput.select(); return; }
    if (e.key === 'c') { e.preventDefault(); openCompose(); return; }
    if (e.key === 'R' && e.shiftKey) { e.preventDefault(); refreshAll(false); return; }

    // Account switching shortcuts (work globally in list, split, and reader views)
    if (e.key === ']') { if (!e.repeat) { e.preventDefault(); cycleAccount(1); } return; }
    if (e.key === '[') { if (!e.repeat) { e.preventDefault(); cycleAccount(-1); } return; }
    if (!e.shiftKey && e.key >= '1' && e.key <= '9') {
      const idx = Number(e.key) - 1;
      if (!e.repeat && idx < state.accounts.length) {
        e.preventDefault();
        switchAccountByIndex(idx);
      }
      return;
    }

    // Keyboard navigation inside open Account Switcher popover (prevent list shortcuts from hijacking Enter/keys)
    if (el.accountPopover.classList.contains('open')) {
      const items = [...el.popoverAccountList.querySelectorAll('[data-switch-account]')];
      if (items.length && (e.key === 'ArrowDown' || e.key === 'j' || e.key === 'ArrowUp' || e.key === 'k')) {
        e.preventDefault();
        const cur = items.indexOf(document.activeElement);
        const dir = (e.key === 'ArrowDown' || e.key === 'j') ? 1 : -1;
        const next = cur >= 0 ? (cur + dir + items.length) % items.length : (dir > 0 ? 0 : items.length - 1);
        items[next].focus();
      }
      return;
    }

    if (state.openMessage) {
      if (e.key === 'u') { e.preventDefault(); closeReader(); return; }
      if (e.key === 'r') { e.preventDefault(); openReplyCompose('reply'); return; }
      if (e.key === 'a') { e.preventDefault(); openReplyCompose('replyAll'); return; }
      if (e.key === 'f') { e.preventDefault(); openReplyCompose('forward'); return; }
      if (e.key === 's') { e.preventDefault(); runFlagAction([state.openMessage.uid], state.openMessage.flagged ? 'unflag' : 'flag'); return; }
      if (e.key === '#' || e.key === 'Delete') { e.preventDefault(); runDelete([state.openMessage.uid]); return; }
      return;
    }

    // List navigation shortcuts
    const len = state.messages.length;
    if (e.key === 'j' || e.key === 'ArrowDown') {
      if (!len) return;
      e.preventDefault();
      state.focusedIndex = Math.min(len - 1, state.focusedIndex + 1);
      renderMailList();
      el.mailList.querySelector(`[data-index="${state.focusedIndex}"]`)?.scrollIntoView({ block: 'nearest' });
      return;
    }
    if (e.key === 'k' || e.key === 'ArrowUp') {
      if (!len) return;
      e.preventDefault();
      state.focusedIndex = Math.max(0, state.focusedIndex <= 0 ? 0 : state.focusedIndex - 1);
      renderMailList();
      el.mailList.querySelector(`[data-index="${state.focusedIndex}"]`)?.scrollIntoView({ block: 'nearest' });
      return;
    }
    const focusedMsg = state.messages[state.focusedIndex];
    if ((e.key === 'o' || e.key === 'Enter') && focusedMsg) {
      e.preventDefault();
      openMessageByUid(focusedMsg.uid);
      return;
    }
    if (e.key === 'x' && focusedMsg) {
      e.preventDefault();
      if (state.selectedUids.has(focusedMsg.uid)) state.selectedUids.delete(focusedMsg.uid);
      else state.selectedUids.add(focusedMsg.uid);
      renderMailList();
      return;
    }
    if (e.key === 's' && focusedMsg) {
      e.preventDefault();
      runFlagAction([focusedMsg.uid], focusedMsg.flagged ? 'unflag' : 'flag');
      return;
    }

    const targetUids = state.selectedUids.size ? [...state.selectedUids] : (focusedMsg ? [focusedMsg.uid] : []);
    if (e.key === 'I' && e.shiftKey && targetUids.length) { e.preventDefault(); runFlagAction(targetUids, 'seen'); return; }
    if (e.key === 'U' && e.shiftKey && targetUids.length) { e.preventDefault(); runFlagAction(targetUids, 'unseen'); return; }
    if ((e.key === '#' || e.key === 'Delete') && targetUids.length) { e.preventDefault(); runDelete(targetUids); return; }
  }

  // ==========================================================================
  // Event Binding
  // ==========================================================================
  function bindEvents() {
    el.btnMenu.addEventListener('click', () => {
      if (window.innerWidth <= 1023) {
        const open = el.shell.classList.toggle('drawer-open');
        el.btnMenu.setAttribute('aria-expanded', String(open));
      } else {
        const collapsed = el.shell.classList.toggle('sidebar-collapsed');
        el.btnMenu.setAttribute('aria-expanded', String(!collapsed));
      }
    });
    el.sidebarBackdrop.addEventListener('click', closeDrawer);

    el.searchForm.addEventListener('submit', (e) => {
      e.preventDefault();
      state.query = el.searchInput.value.trim();
      el.btnSearchClear.hidden = state.query === '';
      state.page = 1;
      fetchMessages();
    });
    el.searchInput.addEventListener('input', () => {
      el.btnSearchClear.hidden = el.searchInput.value.trim() === '';
    });
    el.btnSearchClear.addEventListener('click', () => {
      el.searchInput.value = '';
      el.btnSearchClear.hidden = true;
      if (state.query !== '') {
        state.query = '';
        state.page = 1;
        fetchMessages();
      }
    });

    el.btnTheme.addEventListener('click', cycleTheme);
    el.btnSplitToggle.addEventListener('click', () => setSplitMode(!state.splitMode));
    el.btnFullscreen.addEventListener('click', toggleFullscreen);
    document.addEventListener('fullscreenchange', () => {
      el.btnFullscreen.setAttribute('aria-pressed', String(Boolean(document.fullscreenElement)));
    });
    window.matchMedia('(prefers-color-scheme: dark)').addEventListener('change', () => {
      if ((localStorage.getItem(STORAGE_THEME) || 'system') === 'system') applyTheme('system');
    });

    el.btnShortcuts.addEventListener('click', () => el.shortcutsModal.classList.add('open'));
    el.btnShortcutsClose.addEventListener('click', () => el.shortcutsModal.classList.remove('open'));
    el.shortcutsModal.addEventListener('click', (e) => { if (e.target === el.shortcutsModal) el.shortcutsModal.classList.remove('open'); });

    el.btnAccountMenu.addEventListener('click', (e) => { e.stopPropagation(); toggleAccountPopover(); });
    document.addEventListener('click', (e) => {
      const copyBtn = e.target.closest('[data-copy-email]');
      if (copyBtn) {
        e.stopPropagation();
        copyEmail(copyBtn.dataset.copyEmail, copyBtn);
        return;
      }
      if (el.accountPopover.classList.contains('open') && !el.accountPopover.contains(e.target) && !el.btnAccountMenu.contains(e.target)) {
        closeAccountPopover();
      }
    });

    el.popoverAccountList.addEventListener('click', (e) => {
      const btn = e.target.closest('[data-switch-account]');
      if (!btn) return;
      const id = btn.dataset.switchAccount;
      const acct = state.accounts.find((a) => a.id === id);
      if (acct) switchAccount(acct);
      else closeAccountPopover();
    });

    el.btnAddAccount.addEventListener('click', () => openConnectModal());
    el.btnWelcomeConnect?.addEventListener('click', () => openConnectModal());
    el.btnEditAccount.addEventListener('click', () => { const a = activeAccount(); if (a) openConnectModal(a); });
    el.btnRemoveAccount.addEventListener('click', () => {
      const a = activeAccount();
      if (!a) return;
      if (!window.confirm(`${a.user} の接続情報をこのブラウザから削除しますか？`)) return;
      state.accounts = state.accounts.filter((x) => x.id !== a.id);
      state.activeId = state.accounts[0]?.id || null;
      saveAccounts();
      closeAccountPopover();
      toast(`${a.user} を削除しました`);
      if (state.activeId) {
        loadAccountSession(activeAccount());
      } else {
        state.folders = [];
        state.messages = [];
        state.total = 0;
        state.quota = null;
        closeReader();
        renderAccountUi();
        renderFolders();
        el.mailList.innerHTML = `<div class="empty-state"><h2>アカウントが削除されました</h2><p>新しいアカウントを接続してください。</p><button type="button" class="btn btn-primary" id="btn-reconnect-empty">アカウントを接続</button></div>`;
        $('btn-reconnect-empty')?.addEventListener('click', () => openConnectModal());
      }
    });

    // Connect modal events
    el.connectForm.addEventListener('submit', submitConnectForm);
    el.btnConnectClose.addEventListener('click', closeConnectModal);
    el.btnConnectCancel.addEventListener('click', closeConnectModal);
    el.connectModal.addEventListener('click', (e) => { if (e.target === el.connectModal) closeConnectModal(); });
    el.btnCheckPtr.addEventListener('click', previewPtrForEmail);
    el.inpUser.addEventListener('blur', () => {
      if (el.inpUser.value.includes('@') && !el.inpImapHost.value.trim()) previewPtrForEmail();
    });
    el.btnTogglePw.addEventListener('click', () => {
      const show = el.inpPassword.type === 'password';
      el.inpPassword.type = show ? 'text' : 'password';
      el.btnTogglePw.setAttribute('aria-pressed', String(show));
      el.btnTogglePw.setAttribute('aria-label', show ? 'パスワードを隠す' : 'パスワードを表示');
    });

    // Folder sidebar delegation
    const onFolderClick = (e) => {
      const btn = e.target.closest('button.folder-btn');
      if (!btn) return;
      if (btn.dataset.virtual) selectFolder('INBOX', btn.dataset.virtual);
      else if (btn.dataset.folder) selectFolder(btn.dataset.folder);
    };
    el.systemFolderList.addEventListener('click', onFolderClick);
    el.customFolderList.addEventListener('click', onFolderClick);

    // New folder modal
    el.btnNewFolder.addEventListener('click', () => {
      if (!activeAccount()) { openConnectModal(); return; }
      el.inpFolderName.value = '';
      el.folderModal.classList.add('open');
      setTimeout(() => el.inpFolderName.focus(), 40);
    });
    el.btnFolderClose.addEventListener('click', () => el.folderModal.classList.remove('open'));
    el.btnFolderCancel.addEventListener('click', () => el.folderModal.classList.remove('open'));
    el.folderForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      const acct = activeAccount();
      const name = el.inpFolderName.value.trim();
      if (!acct || !name) return;
      try {
        const data = await apiCall('create_folder', buildAuthPayload(acct, { name }));
        state.folders = data.folders || state.folders;
        el.folderModal.classList.remove('open');
        renderFolders();
        toast(`フォルダ「${name}」を作成しました`);
      } catch (err) {
        toast(`作成に失敗: ${err.message}`, 4500);
      }
    });

    // Filter chips
    document.querySelectorAll('.filter-strip .chip-btn').forEach((btn) => {
      btn.addEventListener('click', () => {
        state.filter = btn.dataset.filter || 'all';
        state.page = 1;
        updateFilterChips();
        fetchMessages();
      });
    });

    // Toolbar actions
    el.btnRefresh.addEventListener('click', () => refreshAll(false));
    el.chkSelectAll.addEventListener('change', () => {
      if (el.chkSelectAll.checked) state.messages.forEach((m) => state.selectedUids.add(m.uid));
      else state.selectedUids.clear();
      renderMailList();
    });
    el.btnBulkRead.addEventListener('click', () => runFlagAction([...state.selectedUids], 'seen'));
    el.btnBulkUnread.addEventListener('click', () => runFlagAction([...state.selectedUids], 'unseen'));
    el.btnBulkMove.addEventListener('click', () => openMoveModal([...state.selectedUids]));
    el.btnBulkDelete.addEventListener('click', () => runDelete([...state.selectedUids]));
    el.btnPrevPage.addEventListener('click', () => { if (state.page > 1) { state.page--; fetchMessages(); } });
    el.btnNextPage.addEventListener('click', () => { if (state.page * PAGE_SIZE < state.total) { state.page++; fetchMessages(); } });

    // Mail list click delegation
    el.mailList.addEventListener('click', (e) => {
      const starBtn = e.target.closest('[data-star-uid]');
      if (starBtn) {
        e.stopPropagation();
        const uid = Number(starBtn.dataset.starUid);
        const m = state.messages.find((x) => x.uid === uid);
        if (m) runFlagAction([uid], m.flagged ? 'unflag' : 'flag');
        return;
      }
      const seenBtn = e.target.closest('[data-quick-seen]');
      if (seenBtn) {
        e.stopPropagation();
        const uid = Number(seenBtn.dataset.quickSeen);
        const m = state.messages.find((x) => x.uid === uid);
        if (m) runFlagAction([uid], m.seen ? 'unseen' : 'seen');
        return;
      }
      const delBtn = e.target.closest('[data-quick-delete]');
      if (delBtn) {
        e.stopPropagation();
        runDelete([Number(delBtn.dataset.quickDelete)]);
        return;
      }
      if (e.target.closest('[data-stop]')) return;

      const row = e.target.closest('.mail-row');
      if (row) {
        state.focusedIndex = Number(row.dataset.index);
        openMessageByUid(Number(row.dataset.uid));
      }
    });

    el.mailList.addEventListener('change', (e) => {
      const chk = e.target.closest('[data-check-uid]');
      if (!chk) return;
      const uid = Number(chk.dataset.checkUid);
      if (chk.checked) state.selectedUids.add(uid);
      else state.selectedUids.delete(uid);
      renderMailList();
    });

    el.mailList.addEventListener('focusin', (e) => {
      const row = e.target.closest('.mail-row');
      if (row) {
        const idx = Number(row.dataset.index);
        if (!Number.isNaN(idx)) state.focusedIndex = idx;
      }
    });

    // Reader toolbar
    el.btnReaderBack.addEventListener('click', closeReader);
    el.btnReaderUnread.addEventListener('click', async () => {
      if (!state.openMessage) return;
      await runFlagAction([state.openMessage.uid], 'unseen');
      closeReader();
    });
    el.btnReaderStar.addEventListener('click', () => {
      if (!state.openMessage) return;
      runFlagAction([state.openMessage.uid], state.openMessage.flagged ? 'unflag' : 'flag');
    });
    el.btnReaderMove.addEventListener('click', () => {
      if (state.openMessage) openMoveModal([state.openMessage.uid]);
    });
    el.btnReaderDelete.addEventListener('click', () => {
      if (state.openMessage) runDelete([state.openMessage.uid]);
    });
    el.btnReaderHeaders.addEventListener('click', () => {
      state.showRawHeaders = !state.showRawHeaders;
      renderReader();
    });
    el.btnReaderPrint.addEventListener('click', () => window.print());

    // Move modal
    el.btnMoveClose.addEventListener('click', () => el.moveModal.classList.remove('open'));
    el.moveModal.addEventListener('click', (e) => { if (e.target === el.moveModal) el.moveModal.classList.remove('open'); });
    el.moveFolderOptions.addEventListener('click', (e) => {
      const btn = e.target.closest('[data-move-dest]');
      if (btn) runMove(btn.dataset.moveDest);
    });

    // Compose events
    el.btnCompose.addEventListener('click', () => openCompose());
    el.btnMobileCompose.addEventListener('click', () => openCompose());
    el.btnComposeClose.addEventListener('click', closeCompose);
    el.btnDiscardCompose.addEventListener('click', closeCompose);
    el.btnComposeMin.addEventListener('click', () => {
      el.composePanel.classList.toggle('minimized');
      el.composePanel.classList.remove('maximized');
    });
    el.btnComposeMax.addEventListener('click', () => {
      el.composePanel.classList.toggle('maximized');
      el.composePanel.classList.remove('minimized');
    });
    el.btnToggleCc.addEventListener('click', () => {
      const show = el.cmpCcRow.hidden;
      el.cmpCcRow.hidden = !show;
      el.cmpBccRow.hidden = !show;
    });
    el.cmpFileInput.addEventListener('change', (e) => handleFileSelection(e.target.files));
    el.cmpAttachments.addEventListener('click', (e) => {
      const btn = e.target.closest('[data-remove-att]');
      if (!btn) return;
      state.composeAttachments.splice(Number(btn.dataset.removeAtt), 1);
      renderComposeAttachments();
    });
    el.composeForm.addEventListener('submit', submitSendMail);
    el.btnSaveDraft.addEventListener('click', saveDraftMail);

    // Keyboard shortcuts
    document.addEventListener('keydown', handleKeydown);

    // Automatic new-mail check when returning to the tab / window / PWA
    document.addEventListener('visibilitychange', () => {
      if (document.visibilityState === 'hidden') {
        state.wasHidden = true;
      } else if (document.visibilityState === 'visible') {
        checkForNewMail('visibility');
      }
    });
    window.addEventListener('focus', () => {
      checkForNewMail('focus');
    });
    window.addEventListener('pageshow', (e) => {
      if (e.persisted) checkForNewMail('force');
    });
    window.addEventListener('online', () => {
      checkForNewMail('online');
    });
  }

  // ==========================================================================
  // Startup & Query Parameter Auto-Connect (?user=...&password=...)
  // ==========================================================================
  async function init() {
    applyTheme(localStorage.getItem(STORAGE_THEME) || 'system');
    setSplitMode(localStorage.getItem(STORAGE_SPLIT) === '1');
    registerPwa();
    loadAccounts();
    bindEvents();
    renderAccountUi();

    const params = new URLSearchParams(window.location.search);
    const qUser = (params.get('user') || '').trim();
    const qPass = params.get('password') || '';

    if (qUser && qPass) {
      const qImapHost = (params.get('imap_host') || '').trim();
      const qSmtpHost = (params.get('smtp_host') || '').trim();
      const autoAcct = {
        id: state.accounts.find((a) => a.user.toLowerCase() === qUser.toLowerCase())?.id || `acct_${Date.now()}`,
        user: qUser,
        password: qPass,
        displayName: (params.get('name') || '').trim(),
        imapHost: qImapHost,
        imapHostExplicit: qImapHost !== '',
        imapPort: Number(params.get('imap_port')) || 993,
        imapEnc: params.get('imap_enc') || 'ssl',
        smtpHost: qSmtpHost,
        smtpHostExplicit: qSmtpHost !== '',
        smtpPort: Number(params.get('smtp_port')) || 465,
        smtpEnc: params.get('smtp_enc') || 'ssl',
        verifyPeer: params.get('verify_peer') !== '0',
        resolvedHost: '',
      };

      // Immediately strip credentials from URL bar & history
      try {
        window.history.replaceState(null, '', window.location.pathname + window.location.hash);
      } catch {}

      el.mailList.innerHTML = `<div class="empty-state"><div class="spinner"></div><p>${esc(qUser)} へ自動接続しています...</p></div>`;
      setSyncing(true);
      try {
        const data = await apiCall('connect', buildAuthPayload(autoAcct));
        autoAcct.resolvedHost = data.server?.imapHost || '';
        const idx = state.accounts.findIndex((a) => a.id === autoAcct.id);
        if (idx >= 0) state.accounts[idx] = autoAcct;
        else state.accounts.push(autoAcct);
        state.activeId = autoAcct.id;
        saveAccounts();
        toast(`${autoAcct.user} に自動接続しました (${autoAcct.resolvedHost})`);
        await loadAccountSession(autoAcct, data);
      } catch (err) {
        renderMailList();
        openConnectModal(autoAcct, `自動接続に失敗しました: ${err.message}`);
      } finally {
        setSyncing(false);
      }
      return;
    }

    const acct = activeAccount();
    if (acct) {
      await loadAccountSession(acct);
    } else if (window.location.hash === '#connect') {
      openConnectModal();
    }
  }

  init();
})();
</script>
</body>
</html>
