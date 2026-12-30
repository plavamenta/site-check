// Security policy for the built app. The dev server is left alone, because hot
// reload needs inline scripts.
const POLICY = [
  "default-src 'self'",
  "script-src 'self'",
  // React style attributes and the printable report use inline styles.
  "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com",
  "font-src https://fonts.gstatic.com",
  "img-src 'self' data:",
  "connect-src 'self'",
  "object-src 'none'",
  "base-uri 'self'",
  "form-action 'self'"
].join('; ')

export const securityHeaders = () => ({
  name: 'sitecheck-security-headers',
  config: () => ({
    preview: {
      headers: {
        // frame-ancestors only works as a header; hosting must send these too.
        'Content-Security-Policy': `${POLICY}; frame-ancestors 'none'`,
        'X-Content-Type-Options': 'nosniff',
        'X-Frame-Options': 'DENY',
        'Referrer-Policy': 'no-referrer'
      }
    }
  }),
  transformIndexHtml: {
    order: 'post',
    handler: (html, context) => context.server ? undefined : [
      { tag: 'meta', attrs: { 'http-equiv': 'Content-Security-Policy', content: POLICY }, injectTo: 'head-prepend' },
      { tag: 'meta', attrs: { name: 'referrer', content: 'no-referrer' }, injectTo: 'head-prepend' }
    ]
  }
})
