import { QRCodeSVG } from 'qrcode.react';
import { useI18n } from '../lib/i18n';
export function randomSecret() {
  return Array.from(
    crypto.getRandomValues(new Uint8Array(32)),
    (b) => 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'[b & 31],
  ).join('');
}
export function Authenticator({
  name,
  secret,
  code,
  setCode,
}: {
  name: string;
  secret: string;
  code: string;
  setCode: (s: string) => void;
}) {
  const zh = useI18n().locale === 'zh';
  const value =
    'otpauth://totp/OpsLink:' +
    encodeURIComponent(name.trim().toLowerCase()) +
    '?' +
    new URLSearchParams({
      secret,
      issuer: 'OpsLink',
      algorithm: 'SHA1',
      digits: '6',
      period: '30',
    }).toString();
  return (
    <div className="otp-enroll">
      {name.trim() ? (
        <QRCodeSVG value={value} level="M" size={190} marginSize={4} title="OpsLink Authenticator" />
      ) : (
        <p>{zh ? '先填写账号 ID' : 'Enter an account ID first'}</p>
      )}
      <p>
        {zh
          ? '用身份验证器扫码，输入当前 6 位动态码。请勿分享二维码。'
          : 'Scan with your authenticator and enter a six-digit code. Keep this QR code private.'}
      </p>
      <details>
        <summary>{zh ? '无法扫码？手动添加' : 'Enter key manually'}</summary>
        <code className="seed">{secret}</code>
      </details>
      <input
        className="input-themed"
        required
        aria-label="TOTP"
        autoComplete="one-time-code"
        maxLength={6}
        placeholder="000000"
        inputMode="numeric"
        pattern="[0-9]{6}"
        value={code}
        onChange={(e) => setCode(e.target.value)}
      />
    </div>
  );
}
