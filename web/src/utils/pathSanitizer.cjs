// Pure filename and path sanitization utilities (CommonJS for offline node --test compatibility)

function sanitizeFilename(name) {
  if (typeof name !== 'string') return 'download';

  const cleaned = name
    .split('')
    .map((c) => {
      // Windows-invalid characters: < > : " / \ | ? *
      if ('<>:"/\\|?*'.includes(c)) return '_';
      // Control characters are not allowed
      const code = c.charCodeAt(0);
      if (code < 32 || (code >= 127 && code <= 159)) return '_';
      return c;
    })
    .join('')
    .trim();

  // Strip trailing periods or spaces which Windows filesystem disallows
  const trimmed = cleaned.replace(/[. ]+$/, '');
  return trimmed.length === 0 ? 'download' : trimmed;
}

function isSafeRelativePath(path) {
  if (typeof path !== 'string' || path.length === 0) return false;
  // Disallow directory traversal or absolute roots
  if (path.includes('..') || path.startsWith('/') || path.startsWith('\\') || /^[a-zA-Z]:/.test(path)) {
    return false;
  }
  return true;
}

/**
 * Name to save a download under. The plain `filename="..."` of a Content-Disposition header is
 * ASCII only, with every other character replaced, so prefer the exact `filename*` form.
 */
function downloadFilename(contentDisposition, knownName) {
  const encoded = /filename\*=UTF-8''([^;\s]+)/i.exec(contentDisposition ?? '');
  if (encoded) {
    try {
      return sanitizeFilename(decodeURIComponent(encoded[1]));
    } catch {
      // Malformed escape sequence: the known name is still exact.
    }
  }
  return sanitizeFilename(knownName);
}

module.exports = {
  sanitizeFilename,
  downloadFilename,
  isSafeRelativePath,
};
