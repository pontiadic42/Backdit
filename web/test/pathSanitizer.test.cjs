const test = require('node:test');
const assert = require('node:assert/strict');
const {
  sanitizeFilename,
  downloadFilename,
  isSafeRelativePath,
} = require('../src/utils/pathSanitizer.cjs');

test('sanitizeFilename removes Windows invalid characters and control chars', () => {
  assert.equal(sanitizeFilename('normal_file.txt'), 'normal_file.txt');
  assert.equal(sanitizeFilename('file<bad>:name*?.txt'), 'file_bad__name__.txt');
  assert.equal(sanitizeFilename('path/with\\slash.bin'), 'path_with_slash.bin');
  assert.equal(sanitizeFilename('pipe|char"quote.doc'), 'pipe_char_quote.doc');
  assert.equal(sanitizeFilename('   '), 'download');
  assert.equal(sanitizeFilename('trailing_dots...'), 'trailing_dots');
  assert.equal(sanitizeFilename('trailing_spaces   '), 'trailing_spaces');
  assert.equal(sanitizeFilename(''), 'download');
});

test('downloadFilename keeps names outside ASCII', () => {
  const header = "attachment; filename=\"__.txt\"; filename*=UTF-8''%E5%86%99%E7%9C%9F.txt";
  assert.equal(downloadFilename(header, 'known.txt'), '写真.txt');
  // Only the lossy form, a malformed one, or no header at all: use the exact known name.
  assert.equal(downloadFilename('attachment; filename="__.txt"', '写真.txt'), '写真.txt');
  assert.equal(downloadFilename("attachment; filename*=UTF-8''%E5%8", '写真.txt'), '写真.txt');
  assert.equal(downloadFilename(null, 'plain.txt'), 'plain.txt');
  assert.equal(downloadFilename("attachment; filename*=UTF-8''a%2Fb.txt", 'x'), 'a_b.txt');
});

test('isSafeRelativePath blocks traversal and absolute roots', () => {
  assert.equal(isSafeRelativePath('documents/report.pdf'), true);
  assert.equal(isSafeRelativePath('image.png'), true);
  assert.equal(isSafeRelativePath('../secrets.txt'), false);
  assert.equal(isSafeRelativePath('folder/../../etc/passwd'), false);
  assert.equal(isSafeRelativePath('/usr/bin'), false);
  assert.equal(isSafeRelativePath('\\Windows\\System32'), false);
  assert.equal(isSafeRelativePath('C:\\Users\\file.txt'), false);
  assert.equal(isSafeRelativePath(''), false);
});
