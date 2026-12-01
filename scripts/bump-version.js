import fs from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

/** 解析 `x.y.z` 语义化版本号为三段数字。 */
export const parseSemver = (version) => {
  const match = String(version ?? '').trim().match(/^v?(\d+)\.(\d+)\.(\d+)$/);
  if (!match) return null;
  return [Number(match[1]), Number(match[2]), Number(match[3])];
};

/** 比较两个 `x.y.z` 语义化版本大小：a > b 返回 1，相等返回 0，a < b 返回 -1。 */
export const compareSemver = (left, right) => {
  const leftParts = parseSemver(left);
  const rightParts = parseSemver(right);
  if (!leftParts || !rightParts) {
    throw new Error(`无效的语义化版本号: left=${left}, right=${right}`);
  }
  for (let index = 0; index < 3; index += 1) {
    if (leftParts[index] > rightParts[index]) return 1;
    if (leftParts[index] < rightParts[index]) return -1;
  }
  return 0;
};

/**
 * 从 GitHub Releases 列表中找出已发布（非草稿）的最大语义化版本号。
 * 忽略未发布的 draft Release，避免历史失败草稿（排在 API 列表首位）导致版本回退并覆写已有正式版。
 */
export const findLatestPublishedVersion = (releases) => {
  if (!Array.isArray(releases)) return '0.0.0';

  let latestVersion = '0.0.0';
  for (const release of releases) {
    if (!release || release.draft) continue;
    const match = String(release.tag_name ?? '').match(/^v?(\d+\.\d+\.\d+)$/);
    if (!match) continue;
    const candidate = match[1];
    if (compareSemver(candidate, latestVersion) > 0) {
      latestVersion = candidate;
    }
  }
  return latestVersion;
};

/** 根据本地版本与线上最大已发布版本计算下一发布版本。 */
export const computeNextVersion = (localVersion, latestPublishedVersion) => {
  const localParts = parseSemver(localVersion);
  if (!localParts) {
    throw new Error(`本地配置版本号无效: ${localVersion}`);
  }
  const latestParts = parseSemver(latestPublishedVersion) ?? [0, 0, 0];

  if (compareSemver(localVersion, latestPublishedVersion) > 0) {
    return `${localParts[0]}.${localParts[1]}.${localParts[2]}`;
  }
  return `${latestParts[0]}.${latestParts[1]}.${latestParts[2] + 1}`;
};

/** 结合当前版本与当前仓库 Releases 计算下一发布版本。 */
export async function getNextVersion() {
  const tauriConfigPath = path.resolve('src-tauri/tauri.conf.json');
  if (!fs.existsSync(tauriConfigPath)) {
    throw new Error(`File not found: ${tauriConfigPath}`);
  }
  const tauriConfig = JSON.parse(fs.readFileSync(tauriConfigPath, 'utf8'));
  const localVersion = tauriConfig.version;

  const githubRef = process.env.GITHUB_REF || '';
  // 1. 如果是手动推送的 tag (v*) 触发，直接使用该 tag 版本
  if (githubRef.startsWith('refs/tags/')) {
    const tag = githubRef.replace('refs/tags/', '');
    const version = tag.replace(/^v/, '');
    console.log(`Triggered by tag push. Using tag version: ${version}`);
    return {
      version,
      tag: `v${version}`,
      prerelease: false,
    };
  }

  // 2. 如果是分支推送触发，获取 GitHub Releases 列表，寻找所有非草稿 Release 中的最大语义化版本号
  const token = process.env.GITHUB_TOKEN;
  const headers = {
    Accept: 'application/vnd.github+json',
    'User-Agent': 'yuyan-swift-vpn',
    'X-GitHub-Api-Version': '2022-11-28',
  };
  if (token && token.trim() !== '') {
    headers.Authorization = `Bearer ${token.trim()}`;
  }

  const repo = process.env.GITHUB_REPOSITORY || 'iamyancong/yuyan-vpn';
  const res = await fetch(`https://api.github.com/repos/${repo}/releases?per_page=100`, { headers });
  if (!res.ok) {
    throw new Error(`Failed to fetch releases from ${repo}: ${res.status} ${res.statusText}`);
  }
  const releases = await res.json();
  const latestVersion = findLatestPublishedVersion(releases);
  const targetVersion = computeNextVersion(localVersion, latestVersion);

  console.log(`Determined next version: ${targetVersion} (local: ${localVersion}, latest: ${latestVersion})`);
  return {
    version: targetVersion,
    tag: `v${targetVersion}`,
    prerelease: process.env.GITHUB_REF !== 'refs/heads/main',
  };
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  getNextVersion().then(({ version, tag, prerelease }) => {
    const githubOutput = process.env.GITHUB_OUTPUT;
    if (githubOutput) {
      fs.appendFileSync(githubOutput, `version=${version}\n`);
      fs.appendFileSync(githubOutput, `tag=${tag}\n`);
      fs.appendFileSync(githubOutput, `prerelease=${prerelease}\n`);
    }
  }).catch((err) => {
    console.error(err);
    process.exit(1);
  });
}
