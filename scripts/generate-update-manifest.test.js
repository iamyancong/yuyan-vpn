import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import {
  formatReleaseNotesFromCommits,
  generateUpdateManifest,
} from './generate-update-manifest.js';

/** 为测试创建一个带签名的更新产物。 */
const createSignedArtifact = (root, target, filename) => {
  const targetDirectory = path.join(root, target);
  fs.mkdirSync(targetDirectory, { recursive: true });
  const artifactPath = path.join(targetDirectory, filename);
  fs.writeFileSync(artifactPath, target);
  fs.writeFileSync(`${artifactPath}.sig`, `signature-${target}\n`);
};

test('生成包含 macOS 双架构与 Windows x86_64 签名资产的 latest.json 与独立更新说明文件', () => {
  const distDirectory = fs.mkdtempSync(path.join(os.tmpdir(), 'yuyan-update-manifest-'));
  const notesOutputPath = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'yuyan-release-notes-')), 'release-notes.md');
  createSignedArtifact(distDirectory, 'darwin-aarch64', 'yuyan_1.2.3_darwin-aarch64.app.tar.gz');
  createSignedArtifact(distDirectory, 'darwin-x86_64', 'yuyan_1.2.3_darwin-x86_64.app.tar.gz');
  createSignedArtifact(distDirectory, 'windows-x86_64', 'yuyan_1.2.3_windows-x86_64-setup.exe');
  fs.writeFileSync(
    path.join(distDirectory, 'windows-x86_64', 'a-unsigned-installer.exe'),
    'unsigned-bundle-copy',
  );

  const manifest = generateUpdateManifest({
    version: '1.2.3',
    tag: 'v1.2.3',
    repository: 'iamyancong/yuyan-vpn',
    distDirectory,
    publishedAt: new Date('2026-07-14T00:00:00.000Z'),
    notes: '• [新功能] 原生 utun 加速引擎\n• [修复] 解决草稿版本覆盖问题',
    notesOutputPath,
  });

  assert.deepEqual(Object.keys(manifest.platforms), [
    'darwin-aarch64',
    'darwin-x86_64',
    'windows-x86_64',
  ]);
  assert.equal(manifest.notes, '• [新功能] 原生 utun 加速引擎\n• [修复] 解决草稿版本覆盖问题');
  assert.equal(manifest.platforms['darwin-aarch64'].signature, 'signature-darwin-aarch64');
  assert.match(manifest.platforms['darwin-x86_64'].url, /iamyancong\/yuyan-vpn\/releases\/download\/v1\.2\.3\/yuyan_1\.2\.3_darwin-x86_64\.app\.tar\.gz$/);
  assert.match(manifest.platforms['windows-x86_64'].url, /v1\.2\.3\/yuyan_1\.2\.3_windows-x86_64-setup\.exe$/);
  assert.deepEqual(
    JSON.parse(fs.readFileSync(path.join(distDirectory, 'latest.json'), 'utf8')),
    manifest,
  );
  assert.equal(
    fs.readFileSync(notesOutputPath, 'utf8'),
    '• [新功能] 原生 utun 加速引擎\n• [修复] 解决草稿版本覆盖问题\n',
  );
});

test('自动提取并分类用户可见提交，过滤版本回写与维护类噪声提交', () => {
  const notes = formatReleaseNotesFromCommits([
    'chore(release): bump version to 1.0.26 [skip ci]',
    'Merge pull request #12 from feat/test',
    'feat(vpn): 升级 macOS 原生 utun 引擎',
    'fix(release): 修复草稿 Release 覆盖问题',
    'perf(update): 新增国内镜像加速与自动回退',
    'refactor(dashboard): 移除冗余连接提示',
    'docs(readme): 更新文档说明',
    'ci: 调整缓存策略',
    'feat(vpn): 升级 macOS 原生 utun 引擎',
  ], '1.0.27');

  assert.equal(
    notes,
    [
      '• [新功能] 升级 macOS 原生 utun 引擎',
      '• [修复] 修复草稿 Release 覆盖问题',
      '• [性能优化] 新增国内镜像加速与自动回退',
      '• [体验优化] 移除冗余连接提示',
    ].join('\n'),
  );
});

test('无有效用户提交时回退默认更新说明，超过上限时自动截断汇总', () => {
  assert.equal(
    formatReleaseNotesFromCommits(['chore(release): bump version to 1.0.26 [skip ci]'], '1.0.27'),
    '雨燕 SwiftVPN 1.0.27 更新',
  );

  const manyCommits = Array.from({ length: 15 }, (_, index) => `fix(vpn): 修复第 ${index + 1} 项边界问题`);
  const truncated = formatReleaseNotesFromCommits(manyCommits, '1.0.27').split('\n');
  assert.equal(truncated.length, 13);
  assert.match(truncated[12], /其余 3 项更新/);
});

test('缺少签名时拒绝生成更新清单', () => {
  const distDirectory = fs.mkdtempSync(path.join(os.tmpdir(), 'yuyan-update-manifest-missing-'));
  createSignedArtifact(distDirectory, 'darwin-aarch64', 'yuyan_1.2.3_darwin-aarch64.app.tar.gz');
  createSignedArtifact(distDirectory, 'windows-x86_64', 'yuyan_1.2.3_windows-x86_64-setup.exe');
  const intelDirectory = path.join(distDirectory, 'darwin-x86_64');
  fs.mkdirSync(intelDirectory, { recursive: true });
  fs.writeFileSync(path.join(intelDirectory, 'yuyan_1.2.3_darwin-x86_64.app.tar.gz'), 'unsigned');

  assert.throws(() => generateUpdateManifest({
    version: '1.2.3',
    tag: 'v1.2.3',
    repository: 'iamyancong/yuyan-vpn',
    distDirectory,
  }), /缺少更新签名/);
});
