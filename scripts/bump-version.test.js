import assert from 'node:assert/strict';
import test from 'node:test';
import {
  compareSemver,
  computeNextVersion,
  findLatestPublishedVersion,
} from './bump-version.js';

test('忽略排在列表首位的草稿 Release 并取最大已发布版本号', () => {
  const releases = [
    { tag_name: 'v1.0.24', draft: true },
    { tag_name: 'v1.0.25', draft: false },
    { tag_name: 'v1.0.23', draft: false },
  ];

  assert.equal(findLatestPublishedVersion(releases), '1.0.25');
  assert.equal(computeNextVersion('1.0.25', findLatestPublishedVersion(releases)), '1.0.26');
});

test('不依赖 API 返回顺序，始终选择语义化版本号最大值', () => {
  const releases = [
    { tag_name: 'v1.0.9', draft: false },
    { tag_name: 'v1.0.10', draft: false },
    { tag_name: 'v1.0.2-beta.1', draft: false },
    { tag_name: 'v2.0.0', draft: true },
  ];

  assert.equal(findLatestPublishedVersion(releases), '1.0.10');
  assert.equal(computeNextVersion('1.0.10', '1.0.10'), '1.0.11');
});

test('本地手动提升大版本或次版本时优先采用本地版本', () => {
  assert.equal(computeNextVersion('1.1.0', '1.0.25'), '1.1.0');
  assert.equal(computeNextVersion('1.0.23', '1.0.25'), '1.0.26');
  assert.equal(compareSemver('1.0.26', '1.0.25'), 1);
  assert.equal(compareSemver('1.0.9', '1.0.10'), -1);
});
