const LOOPBACK_CAPTCHA_PREFIX = /^http:\/\/(?:127\.0\.0\.1|localhost):(\d+)(?:[/?#]|$)/;

/**
 * 校验图形验证码页面地址仅允许指向本机回环 HTTP 服务（`http://127.0.0.1:<port>` 或 `http://localhost:<port>`）。
 *
 * 除前缀校验外，还通过标准 `URL` 解析确认协议、主机名、合法端口与空认证段，防止 `@evil.com` 等解析绕过。
 */
export const isAllowedCaptchaUrl = (rawUrl: string): boolean => {
  if (!rawUrl.startsWith('http://127.0.0.1:') && !rawUrl.startsWith('http://localhost:')) {
    return false;
  }
  const match = LOOPBACK_CAPTCHA_PREFIX.exec(rawUrl);
  if (!match) return false;
  const port = Number(match[1]);
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    return false;
  }
  try {
    const parsed = new URL(rawUrl);
    return (
      parsed.protocol === 'http:'
      && (parsed.hostname === '127.0.0.1' || parsed.hostname === 'localhost')
      && parsed.username === ''
      && parsed.password === ''
    );
  } catch {
    return false;
  }
};
