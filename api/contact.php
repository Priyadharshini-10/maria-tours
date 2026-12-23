<?php
declare(strict_types=1);

ini_set('display_errors', '0');

header('Content-Type: application/json; charset=utf-8');
header('Cache-Control: no-store, no-cache, must-revalidate');
header('X-Content-Type-Options: nosniff');

const DEFAULT_RECIPIENT_EMAIL = 'reachmydestination@gmail.com';
const RATE_WINDOW_SECONDS = 900; // 15 minutes
const RATE_MAX_REQUESTS = 5;
const MAX_BODY_BYTES = 16384;

function respondJson(int $status, array $payload): void
{
    http_response_code($status);
    echo json_encode($payload, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
    exit;
}

function utf8Length(string $value): int
{
    return function_exists('mb_strlen') ? mb_strlen($value, 'UTF-8') : strlen($value);
}

function utf8Slice(string $value, int $start, int $length): string
{
    return function_exists('mb_substr')
        ? mb_substr($value, $start, $length, 'UTF-8')
        : substr($value, $start, $length);
}

function loadEnvFile(string $path): array
{
    $vars = [];
    if (!is_file($path) || !is_readable($path)) {
        return $vars;
    }

    $lines = file($path, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
    if ($lines === false) {
        return $vars;
    }

    foreach ($lines as $line) {
        $trimmed = trim($line);
        if ($trimmed === '' || strncmp($trimmed, '#', 1) === 0) {
            continue;
        }
        $eqPos = strpos($trimmed, '=');
        if ($eqPos === false) {
            continue;
        }
        $key = trim(substr($trimmed, 0, $eqPos));
        $val = trim(substr($trimmed, $eqPos + 1));
        if ($key === '') {
            continue;
        }
        if (
            strlen($val) >= 2 &&
            (($val[0] === '"' && $val[strlen($val) - 1] === '"') ||
             ($val[0] === "'" && $val[strlen($val) - 1] === "'"))
        ) {
            $val = substr($val, 1, -1);
        }
        $vars[$key] = $val;
    }

    return $vars;
}

function getConfig(array $envMap, string $key, string $default = ''): string
{
    if (isset($envMap[$key]) && $envMap[$key] !== '') {
        return (string)$envMap[$key];
    }
    if (isset($_ENV[$key]) && $_ENV[$key] !== '') {
        return (string)$_ENV[$key];
    }
    if (isset($_SERVER[$key]) && $_SERVER[$key] !== '') {
        return (string)$_SERVER[$key];
    }
    $val = getenv($key);
    if ($val !== false && $val !== '') {
        return (string)$val;
    }
    return $default;
}

function checkRateLimit(string $ip): bool
{
    $file = rtrim(sys_get_temp_dir(), DIRECTORY_SEPARATOR)
        . DIRECTORY_SEPARATOR
        . 'maria_tours_rl_'
        . hash('sha256', $ip)
        . '.json';

    $fh = @fopen($file, 'c+');
    if ($fh === false) {
        return true; // Fail open if shared host restricts temp dir
    }

    try {
        if (!flock($fh, LOCK_EX)) {
            return true;
        }

        $raw = stream_get_contents($fh);
        $now = time();
        $cutoff = $now - RATE_WINDOW_SECONDS;
        $timestamps = [];

        if (is_string($raw) && $raw !== '') {
            $decoded = json_decode($raw, true);
            if (is_array($decoded)) {
                foreach ($decoded as $ts) {
                    if (is_int($ts) && $ts > $cutoff) {
                        $timestamps[] = $ts;
                    }
                }
            }
        }

        if (count($timestamps) >= RATE_MAX_REQUESTS) {
            return false;
        }

        $timestamps[] = $now;
        rewind($fh);
        ftruncate($fh, 0);
        fwrite($fh, json_encode($timestamps));
        fflush($fh);
        return true;
    } finally {
        @flock($fh, LOCK_UN);
        @fclose($fh);
    }
}

function stripNullBytes(string $value): string
{
    return str_replace("\0", '', $value);
}

function hasHeaderInjection(string $value): bool
{
    return preg_match('/[\r\n\0]/', $value) === 1;
}

function sanitizeSingleLine(string $value, int $maxLen = 200): string
{
    $cleaned = stripNullBytes($value);
    $cleaned = preg_replace('/[\r\n\t]+/', ' ', $cleaned) ?? $cleaned;
    $cleaned = preg_replace('/\s+/', ' ', $cleaned) ?? $cleaned;
    return utf8Slice(trim($cleaned), 0, $maxLen);
}

function sanitizeMultiLine(string $value, int $maxLen = 2000): string
{
    $cleaned = stripNullBytes($value);
    $cleaned = str_replace(["\r\n", "\r"], "\n", $cleaned);
    return utf8Slice(trim($cleaned), 0, $maxLen);
}

function escapeHtml(string $value): string
{
    return htmlspecialchars($value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

function isValidPhone(string $value): bool
{
    $compact = preg_replace('/[\s\-().]/', '', $value) ?? '';
    if ($compact === '') {
        return false;
    }
    return preg_match('/^(\+91|91|0)?[6-9]\d{9}$/', $compact) === 1
        || preg_match('/^\+[1-9]\d{7,14}$/', $compact) === 1;
}

function isValidEmail(string $value): bool
{
    $trimmed = trim($value);
    if ($trimmed === '' || strlen($trimmed) > 254) {
        return false;
    }
    if (hasHeaderInjection($trimmed) || preg_match('/[<>,;\s"\']/', $trimmed) === 1) {
        return false;
    }
    return filter_var($trimmed, FILTER_VALIDATE_EMAIL) !== false;
}

function isValidIsoDate(string $value): bool
{
    if (preg_match('/^(\d{4})-(\d{2})-(\d{2})$/', $value, $m) !== 1) {
        return false;
    }
    return checkdate((int)$m[2], (int)$m[3], (int)$m[1]);
}

function validateAndNormalizeEnquiry(array $raw): array
{
    $honeypot = trim(stripNullBytes((string)($raw['website'] ?? '')));
    if ($honeypot !== '') {
        return ['valid' => false, 'status' => 400, 'error' => 'Unable to process submission.'];
    }

    $rawName = (string)($raw['n'] ?? $raw['name'] ?? '');
    $rawPhone = (string)($raw['p'] ?? $raw['phone'] ?? '');
    $rawEmail = (string)($raw['e'] ?? $raw['email'] ?? '');
    $rawTourType = (string)($raw['t'] ?? $raw['tourType'] ?? 'Domestic');
    $rawDestination = (string)($raw['d'] ?? $raw['destination'] ?? '');
    $rawTravelDate = (string)($raw['dt'] ?? $raw['travelDate'] ?? '');
    $rawTravellers = (string)($raw['tr'] ?? $raw['travellers'] ?? '');
    $rawMessage = (string)($raw['m'] ?? $raw['message'] ?? '');
    $rawSource = sanitizeSingleLine((string)($raw['source'] ?? 'contact'), 20);
    $source = ($rawSource === 'popup') ? 'popup' : 'contact';

    foreach ([$rawName, $rawPhone, $rawEmail, $rawTourType, $rawDestination, $rawTravelDate] as $field) {
        if (hasHeaderInjection($field)) {
            return ['valid' => false, 'status' => 400, 'error' => 'Invalid characters detected in submission.'];
        }
    }

    $name = sanitizeSingleLine($rawName, 120);
    if ($name === '') {
        return ['valid' => false, 'status' => 400, 'error' => 'Please enter your name.'];
    }

    $phone = sanitizeSingleLine($rawPhone, 25);
    if (!isValidPhone($phone)) {
        return ['valid' => false, 'status' => 400, 'error' => 'Please enter a valid mobile number.'];
    }

    $email = sanitizeSingleLine($rawEmail, 254);
    if ($email !== '' && !isValidEmail($email)) {
        return ['valid' => false, 'status' => 400, 'error' => 'Please enter a valid email address.'];
    }

    $tourType = sanitizeSingleLine($rawTourType, 30);
    if ($tourType === '') {
        $tourType = 'Domestic';
    }
    if (!in_array($tourType, ['Domestic', 'International'], true)) {
        return ['valid' => false, 'status' => 400, 'error' => 'Please select Domestic or International tour.'];
    }

    $destination = sanitizeSingleLine($rawDestination, 150);

    $travelDate = sanitizeSingleLine($rawTravelDate, 20);
    if ($travelDate !== '' && !isValidIsoDate($travelDate)) {
        return ['valid' => false, 'status' => 400, 'error' => 'Please enter a valid preferred travel date.'];
    }

    $travellersRaw = sanitizeSingleLine($rawTravellers, 10);
    $travellers = '';
    if ($travellersRaw !== '') {
        if (preg_match('/^\d+$/', $travellersRaw) !== 1) {
            return ['valid' => false, 'status' => 400, 'error' => 'Number of travellers must be a valid whole number.'];
        }
        $count = (int)$travellersRaw;
        if ($count < 1 || $count > 500) {
            return ['valid' => false, 'status' => 400, 'error' => 'Number of travellers must be between 1 and 500.'];
        }
        $travellers = (string)$count;
    }

    $message = sanitizeMultiLine($rawMessage, 2000);

    return [
        'valid' => true,
        'data' => [
            'name' => $name,
            'phone' => $phone,
            'email' => $email,
            'tourType' => $tourType,
            'destination' => $destination,
            'travelDate' => $travelDate,
            'travellers' => $travellers,
            'message' => $message,
            'source' => $source,
        ],
    ];
}

function buildEnquiryEmail(array $data): array
{
    $isPopup = (($data['source'] ?? 'contact') === 'popup');
    $now = new DateTimeImmutable('now', new DateTimeZone('Asia/Kolkata'));
    $timestamp = $now->format('l, j F Y, g:i:s A') . ' (IST)';

    $travelDateDisplay = 'Not specified';
    if ($data['travelDate'] !== '') {
        $dtObj = DateTimeImmutable::createFromFormat('!Y-m-d', $data['travelDate'], new DateTimeZone('UTC'));
        $travelDateDisplay = $dtObj ? $dtObj->format('d M Y') : $data['travelDate'];
    }

    $emailDisplay = $data['email'] !== '' ? $data['email'] : 'Not provided';
    $destinationDisplay = $data['destination'] !== '' ? $data['destination'] : 'Not specified';
    $travellersDisplay = $data['travellers'] !== '' ? $data['travellers'] : 'Not specified';
    $messageDisplay = $data['message'] !== '' ? $data['message'] : 'No special requirements mentioned.';

    $subject = $isPopup
        ? 'New Website Popup Enquiry – Maria Tours'
        : 'New Travel Enquiry – Maria Tours';

    $text = implode("\n", [
        $isPopup ? 'NEW WEBSITE POPUP ENQUIRY – MARIA TOURS' : 'NEW TRAVEL ENQUIRY – MARIA TOURS',
        '========================================',
        'Customer Name:              ' . $data['name'],
        'Email Address:              ' . $emailDisplay,
        'Mobile Number:              ' . $data['phone'],
        'Domestic / International:   ' . $data['tourType'],
        'Destination Interested In:  ' . $destinationDisplay,
        'Number of Travellers:       ' . $travellersDisplay,
        'Preferred Travel Date:      ' . $travelDateDisplay,
        'Submission Date and Time:   ' . $timestamp,
        '',
        'Message / Special Requirements:',
        $messageDisplay,
        '',
        '----------------------------------------',
        'Maria Tours · Coimbatore',
        'Phone: 7708104889 · 9344140575',
    ]);

    $safeMessageHtml = nl2br(escapeHtml($messageDisplay), false);
    $telHref = escapeHtml(preg_replace('/\s+/', '', $data['phone']) ?? $data['phone']);

    $emailCell = $data['email'] !== ''
        ? '<a href="mailto:' . escapeHtml($data['email']) . '" style="color:#0e9aa7;text-decoration:none;font-weight:600;">' . escapeHtml($data['email']) . '</a>'
        : '<span style="color:#6b7280;">Not provided</span>';

    $rows = [
        ['Customer Name', escapeHtml($data['name'])],
        ['Email Address', $emailCell],
        ['Mobile Number', '<a href="tel:' . $telHref . '" style="color:#1d2433;text-decoration:none;font-weight:600;">' . escapeHtml($data['phone']) . '</a>'],
        ['Domestic / International Tour', escapeHtml($data['tourType'])],
        ['Destination Interested In', escapeHtml($destinationDisplay)],
        ['Number of Travellers', escapeHtml($travellersDisplay)],
        ['Preferred Travel Date', escapeHtml($travelDateDisplay)],
        ['Submission Date and Time', escapeHtml($timestamp)],
    ];

    $rowsHtml = '';
    foreach ($rows as $idx => $row) {
        $bg = ($idx % 2 === 0) ? '#ffffff' : '#fffaf0';
        $rowsHtml .= '<tr style="background:' . $bg . ';">'
            . '<td style="padding:12px 16px;border-bottom:1px solid #ece5d8;font-size:13px;font-weight:700;color:#5b6475;width:38%;vertical-align:top;">' . $row[0] . '</td>'
            . '<td style="padding:12px 16px;border-bottom:1px solid #ece5d8;font-size:14px;color:#1d2433;vertical-align:top;">' . $row[1] . '</td>'
            . '</tr>';
    }

    $replyBtnHtml = '';
    if ($data['email'] !== '') {
        $mailtoSubject = rawurlencode('Re: Your Travel Enquiry – Maria Tours');
        $replyBtnHtml = '<div style="margin-top:22px;text-align:center;">'
            . '<a href="mailto:' . escapeHtml($data['email']) . '?subject=' . $mailtoSubject . '" style="display:inline-block;padding:12px 26px;border-radius:999px;background:#ff6b57;color:#ffffff;font-size:14px;font-weight:700;text-decoration:none;">Reply to ' . escapeHtml($data['name']) . '</a>'
            . '</div>';
    }

    $html = '<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>' . escapeHtml($subject) . '</title>
</head>
<body style="margin:0;padding:0;background:#fffaf0;font-family:\'DM Sans\',Arial,Helvetica,sans-serif;color:#1d2433;">
  <table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="background:#fffaf0;padding:28px 14px;">
    <tr>
      <td align="center">
        <table role="presentation" width="600" cellspacing="0" cellpadding="0" style="max-width:600px;width:100%;background:#ffffff;border-radius:18px;overflow:hidden;border:1px solid #ece5d8;box-shadow:0 8px 24px rgba(29,36,51,0.08);">
          <tr>
            <td style="background:#0e9aa7;background:linear-gradient(135deg,#0e9aa7,#14b8a6);padding:26px 28px;color:#ffffff;">
              <div style="font-size:12px;font-weight:700;letter-spacing:1.6px;text-transform:uppercase;opacity:0.9;">' . ($isPopup ? 'Website Popup Enquiry' : 'Website Enquiry Notification') . '</div>
              <h1 style="margin:6px 0 4px;font-family:Georgia,\'Times New Roman\',serif;font-size:24px;line-height:1.25;color:#ffffff;">Maria Tours</h1>
              <p style="margin:0;font-size:14px;opacity:0.95;">' . ($isPopup ? 'A visitor submitted a new travel enquiry via the global website popup.' : 'A visitor submitted a new travel enquiry via the Contact Us form.') . '</p>
            </td>
          </tr>
          <tr>
            <td style="padding:24px 28px;">
              <div style="margin-bottom:16px;">
                <span style="display:inline-block;padding:5px 12px;border-radius:999px;background:#fff1ee;color:#ff6b57;font-size:12px;font-weight:700;letter-spacing:0.4px;">' . escapeHtml($data['tourType']) . ' Tour Enquiry</span>
              </div>
              <table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="border:1px solid #ece5d8;border-radius:12px;overflow:hidden;border-collapse:collapse;">
                ' . $rowsHtml . '
              </table>
              <div style="margin-top:20px;padding:16px 18px;background:#fffaf0;border-left:4px solid #14b8a6;border-radius:8px;">
                <div style="font-size:12px;font-weight:700;text-transform:uppercase;letter-spacing:0.8px;color:#5b6475;margin-bottom:6px;">Message / Special Requirements</div>
                <div style="font-size:14px;line-height:1.6;color:#1d2433;">' . $safeMessageHtml . '</div>
              </div>
              ' . $replyBtnHtml . '
            </td>
          </tr>
          <tr>
            <td style="background:#1d2433;color:#e8e4da;padding:18px 28px;font-size:12px;line-height:1.6;">
              <strong style="color:#ffffff;">Maria Tours</strong> · 132, Dr. Alagappa Road, Tatabad, Coimbatore – 641012<br>
              Phone: 7708104889 · 9344140575 · Email: reachmydestination@gmail.com
            </td>
          </tr>
        </table>
      </td>
    </tr>
  </table>
</body>
</html>';

    return [
        'subject' => $subject,
        'text' => $text,
        'html' => $html,
        'replyTo' => ($data['email'] !== '' && isValidEmail($data['email'])) ? $data['email'] : '',
    ];
}

function smtpReadResponse($fp): array
{
    $response = '';
    $code = 0;

    while (($line = fgets($fp, 2048)) !== false) {
        $response .= $line;
        if (strlen($line) >= 3) {
            $code = (int)substr($line, 0, 3);
        }
        if (strlen($line) < 4 || $line[3] === ' ') {
            break;
        }
    }

    return [$code, $response];
}

function smtpExpect($fp, string $command, int $expectedCode, string $stage): void
{
    if ($command !== '') {
        fwrite($fp, $command . "\r\n");
    }
    [$code, $resp] = smtpReadResponse($fp);
    if ($code !== $expectedCode) {
        throw new RuntimeException($stage . '_CODE_' . $code);
    }
}

function encodeMimeHeader(string $value): string
{
    return '=?UTF-8?B?' . base64_encode($value) . '?=';
}

function sendGmailSmtp(
    string $gmailUser,
    string $gmailAppPassword,
    string $recipientEmail,
    array $emailContent
): void {
    $sslContext = stream_context_create([
        'ssl' => [
            'verify_peer' => true,
            'verify_peer_name' => true,
            'peer_name' => 'smtp.gmail.com',
            'allow_self_signed' => false,
        ],
    ]);

    $fp = @stream_socket_client(
        'ssl://smtp.gmail.com:465',
        $errno,
        $errstr,
        12,
        STREAM_CLIENT_CONNECT,
        $sslContext
    );

    $usedStartTls = false;
    if ($fp === false) {
        // Fallback to port 587 STARTTLS if port 465 is restricted
        $fp = @stream_socket_client(
            'tcp://smtp.gmail.com:587',
            $errno,
            $errstr,
            12,
            STREAM_CLIENT_CONNECT,
            $sslContext
        );
        if ($fp === false) {
            throw new RuntimeException('SMTP_CONNECT_FAILED');
        }
        $usedStartTls = true;
    }

    stream_set_timeout($fp, 15);

    try {
        smtpExpect($fp, '', 220, 'GREETING');

        $ehloHost = preg_replace('/[^a-zA-Z0-9.\-]/', '', (string)($_SERVER['SERVER_NAME'] ?? 'localhost')) ?: 'localhost';
        smtpExpect($fp, 'EHLO ' . $ehloHost, 250, 'EHLO');

        if ($usedStartTls) {
            smtpExpect($fp, 'STARTTLS', 220, 'STARTTLS');
            $cryptoMethod = STREAM_CRYPTO_METHOD_TLSv1_2_CLIENT;
            if (defined('STREAM_CRYPTO_METHOD_TLSv1_3_CLIENT')) {
                $cryptoMethod |= STREAM_CRYPTO_METHOD_TLSv1_3_CLIENT;
            }
            if (@stream_socket_enable_crypto($fp, true, $cryptoMethod) !== true) {
                throw new RuntimeException('STARTTLS_CRYPTO_FAILED');
            }
            smtpExpect($fp, 'EHLO ' . $ehloHost, 250, 'EHLO_TLS');
        }

        smtpExpect($fp, 'AUTH LOGIN', 334, 'AUTH_INIT');
        smtpExpect($fp, base64_encode($gmailUser), 334, 'AUTH_USER');
        smtpExpect($fp, base64_encode($gmailAppPassword), 235, 'AUTH_PASS');

        smtpExpect($fp, 'MAIL FROM:<' . $gmailUser . '>', 250, 'MAIL_FROM');
        smtpExpect($fp, 'RCPT TO:<' . $recipientEmail . '>', 250, 'RCPT_TO');
        smtpExpect($fp, 'DATA', 354, 'DATA_INIT');

        $boundary = '=_mt_' . bin2hex(random_bytes(12));
        $headers = [
            'Date: ' . gmdate('D, d M Y H:i:s') . ' +0000',
            'From: ' . encodeMimeHeader('Maria Tours Website') . ' <' . $gmailUser . '>',
            'To: <' . $recipientEmail . '>',
        ];
        if ($emailContent['replyTo'] !== '') {
            $headers[] = 'Reply-To: <' . $emailContent['replyTo'] . '>';
        }
        $headers[] = 'Subject: ' . encodeMimeHeader($emailContent['subject']);
        $headers[] = 'MIME-Version: 1.0';
        $headers[] = 'Content-Type: multipart/alternative; boundary="' . $boundary . '"';

        $textEncoded = chunk_split(base64_encode($emailContent['text']), 76, "\r\n");
        $htmlEncoded = chunk_split(base64_encode($emailContent['html']), 76, "\r\n");

        $mimeMessage = implode("\r\n", $headers) . "\r\n\r\n"
            . '--' . $boundary . "\r\n"
            . "Content-Type: text/plain; charset=UTF-8\r\n"
            . "Content-Transfer-Encoding: base64\r\n\r\n"
            . $textEncoded . "\r\n"
            . '--' . $boundary . "\r\n"
            . "Content-Type: text/html; charset=UTF-8\r\n"
            . "Content-Transfer-Encoding: base64\r\n\r\n"
            . $htmlEncoded . "\r\n"
            . '--' . $boundary . "--\r\n";

        // Dot-stuffing per RFC 5321
        $mimeMessage = preg_replace('/^\./m', '..', $mimeMessage) ?? $mimeMessage;

        fwrite($fp, $mimeMessage . "\r\n.\r\n");
        smtpExpect($fp, '', 250, 'DATA_END');

        @fwrite($fp, "QUIT\r\n");
    } finally {
        @fclose($fp);
    }
}

// ---------- Request Handling ----------
$method = strtoupper((string)($_SERVER['REQUEST_METHOD'] ?? 'GET'));
if ($method === 'OPTIONS') {
    http_response_code(204);
    exit;
}
if ($method !== 'POST') {
    header('Allow: POST');
    respondJson(405, ['ok' => false, 'error' => 'Method not allowed.']);
}

$clientIp = (string)($_SERVER['REMOTE_ADDR'] ?? 'unknown');
if (!checkRateLimit($clientIp)) {
    respondJson(429, [
        'ok' => false,
        'error' => 'Too many enquiries sent. Please wait a few minutes or contact us directly.',
    ]);
}

$rawInput = file_get_contents('php://input', false, null, 0, MAX_BODY_BYTES + 1);
if ($rawInput === false) {
    respondJson(400, ['ok' => false, 'error' => 'Unable to read request body.']);
}
if (strlen($rawInput) > MAX_BODY_BYTES) {
    respondJson(413, ['ok' => false, 'error' => 'Request payload is too large.']);
}

$body = $_POST;
$contentType = strtolower((string)($_SERVER['CONTENT_TYPE'] ?? ''));
$trimmedInput = ltrim($rawInput);
if (strpos($contentType, 'application/json') !== false || ($rawInput !== '' && strncmp($trimmedInput, '{', 1) === 0)) {
    $decoded = json_decode($rawInput, true);
    if (json_last_error() !== JSON_ERROR_NONE || !is_array($decoded)) {
        respondJson(400, ['ok' => false, 'error' => 'Invalid JSON request.']);
    }
    $body = $decoded;
}

$validation = validateAndNormalizeEnquiry($body);
if (!$validation['valid']) {
    respondJson((int)$validation['status'], [
        'ok' => false,
        'error' => $validation['error'],
    ]);
}

$envMap = loadEnvFile(dirname(__DIR__) . DIRECTORY_SEPARATOR . '.env');
$gmailUser = trim(getConfig($envMap, 'GMAIL_USER'));
$gmailAppPassword = preg_replace('/\s+/', '', trim(getConfig($envMap, 'GMAIL_APP_PASSWORD'))) ?? '';
$recipientEmail = trim(getConfig($envMap, 'CONTACT_RECIPIENT_EMAIL', DEFAULT_RECIPIENT_EMAIL));
if ($recipientEmail === '' || !isValidEmail($recipientEmail)) {
    $recipientEmail = DEFAULT_RECIPIENT_EMAIL;
}

if ($gmailUser === '' || $gmailAppPassword === '' || !isValidEmail($gmailUser)) {
    error_log('[contact] Gmail SMTP credentials are not configured');
    respondJson(502, [
        'ok' => false,
        'error' => "Sorry, we couldn't submit your enquiry at the moment. Please try again or contact us directly.",
    ]);
}

try {
    $emailContent = buildEnquiryEmail($validation['data']);
    sendGmailSmtp($gmailUser, $gmailAppPassword, $recipientEmail, $emailContent);

    respondJson(200, [
        'ok' => true,
        'message' => 'Thank you for contacting Maria Tours! Your enquiry has been received successfully. Our team will get in touch with you shortly.',
    ]);
} catch (Throwable $e) {
    error_log('[contact] Email delivery failed (' . $e->getMessage() . ')');
    respondJson(502, [
        'ok' => false,
        'error' => "Sorry, we couldn't submit your enquiry at the moment. Please try again or contact us directly.",
    ]);
}
