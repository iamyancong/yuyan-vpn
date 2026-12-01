import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

/** Tauri 静态更新清单支持的平台和产物扩展名。 */
const UPDATE_TARGETS = {
  'darwin-aarch64': '.app.tar.gz',
  'darwin-x86_64': '.app.tar.gz',
  'windows-x86_64': '.exe',
};

/** 更新说明展示的最大条目数量，保证客户端 Popover 简洁可读。 */
const MAX_RELEASE_NOTE_ITEMS = 12;

/** Conventional Commits 类型到用户可读标签的映射。 */
const COMMIT_TYPE_LABELS = {
  feat: '新功能',
  fix: '修复',
  perf: '性能优化',
  refactor: '体验优化',
};

/** 递归读取目录中的全部文件。 */
const listFiles = (directory) => fs.readdirSync(directory, { withFileTypes: true }).flatMap((entry) => {
  const entryPath = path.join(directory, entry.name);
  return entry.isDirectory() ? listFiles(entryPath) : [entryPath];
});

/** 为 GitHub Release 资产名称生成安全 URL。 */
const createAssetUrl = (repository, tag, filename) => {
  return `https://github.com/${repository}/releases/download/${encodeURIComponent(tag)}/${encodeURIComponent(filename)}`;
};

/**
 * 将一组 Git 提交标题整理为面向终端用户的中文更新说明。
 * @param {string[]} commitSubjects 提交标题列表（通常由新到旧）
 * @param {string} version 目标发布版本号
 * @returns {string} 面向客户端与 GitHub Release 的更新说明文本
 */
export const formatReleaseNotesFromCommits = (commitSubjects, version) => {
  const fallback = `雨燕 SwiftVPN ${version} 更新`;
  if (!Array.isArray(commitSubjects) || commitSubjects.length === 0) {
    return fallback;
  }

  const seen = new Set();
  const formatted = [];

  for (const rawSubject of commitSubjects) {
    const subject = String(rawSubject ?? '').trim();
    if (!subject) continue;
    if (/^Merge\b/i.test(subject)) continue;
    if (/\[skip ci\]/i.test(subject)) continue;
    if (/^chore\(release\):/i.test(subject)) continue;
    if (/^(?:chore|ci|docs|style|test|build)(?:\([^)]*\))?:/i.test(subject)) continue;

    const match = subject.match(/^([a-z]+)(?:\(([^)]+)\))?!?:\s*(.+)$/i);
    let item;
    if (match) {
      const type = match[1].toLowerCase();
      const description = match[3].trim();
      const label = COMMIT_TYPE_LABELS[type];
      if (!label || !description) continue;
      item = `• [${label}] ${description}`;
    } else {
      item = `• ${subject}`;
    }

    if (seen.has(item)) continue;
    seen.add(item);
    formatted.push(item);
  }

  if (formatted.length === 0) {
    return fallback;
  }

  const visibleItems = formatted.slice(0, MAX_RELEASE_NOTE_ITEMS);
  if (formatted.length > MAX_RELEASE_NOTE_ITEMS) {
    visibleItems.push(`• 其余 ${formatted.length - MAX_RELEASE_NOTE_ITEMS} 项更新请查看 GitHub Release`);
  }
  return visibleItems.join('\n');
};

/**
 * 从当前 Git 仓库提取上一已发布版本 tag 到 HEAD 之间的更新说明。
 * @param {{ repositoryRoot?: string; currentTag?: string; version: string }} options 提取参数
 * @returns {string} 生成的更新说明；无法读取 Git 历史时回退默认文案
 */
export const collectReleaseNotes = ({
  repositoryRoot = process.cwd(),
  currentTag = '',
  version,
}) => {
  try {
    const rawTags = execFileSync(
      'git',
      ['tag', '--merged', 'HEAD', '--list', 'v*', '--sort=-v:refname'],
      { cwd: repositoryRoot, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] },
    );
    const normalizedCurrentTag = currentTag.startsWith('v') ? currentTag : `v${currentTag}`;
    const previousTag = rawTags
      .split(/\r?\n/)
      .map((item) => item.trim())
      .find((tag) => /^v\d+\.\d+\.\d+$/.test(tag) && tag !== normalizedCurrentTag);

    const logRange = previousTag ? `${previousTag}..HEAD` : 'HEAD';
    const logArgs = previousTag
      ? ['log', '--no-merges', '--pretty=format:%s', logRange]
      : ['log', '--no-merges', '-n', '20', '--pretty=format:%s', logRange];
    const rawLog = execFileSync(
      'git',
      logArgs,
      { cwd: repositoryRoot, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] },
    );
    const subjects = rawLog.split(/\r?\n/).filter(Boolean);
    return formatReleaseNotesFromCommits(subjects, version);
  } catch {
    return `雨燕 SwiftVPN ${version} 更新`;
  }
};

/**
 * 生成包含三平台签名与下载地址的 Tauri updater 静态清单。
 * @param {{
 *   version: string;
 *   tag: string;
 *   repository: string;
 *   distDirectory: string;
 *   publishedAt?: Date;
 *   notes?: string;
 *   notesOutputPath?: string;
 *   repositoryRoot?: string;
 * }} options 生成参数
 * @returns {object} 生成后的清单对象
 */
export const generateUpdateManifest = ({
  version,
  tag,
  repository,
  distDirectory,
  publishedAt = new Date(),
  notes,
  notesOutputPath,
  repositoryRoot,
}) => {
  if (!/^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$/.test(version)) {
    throw new Error(`更新版本号不是有效 SemVer：${version}`);
  }
  if (!/^v?\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$/.test(tag)) {
    throw new Error(`Release Tag 不是有效版本：${tag}`);
  }
  if (!/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(repository)) {
    throw new Error(`GitHub 仓库名称无效：${repository}`);
  }

  const files = listFiles(distDirectory);
  const platforms = Object.fromEntries(Object.entries(UPDATE_TARGETS).map(([target, extension]) => {
    const targetDirectory = `${path.sep}${target}${path.sep}`;
    const artifacts = files.filter((file) => file.includes(targetDirectory)
      && file.endsWith(extension)
      && !file.endsWith('.sig'));
    if (!artifacts.length) throw new Error(`缺少 ${target} 更新产物 ${extension}`);

    const artifact = artifacts.find((file) => fs.existsSync(`${file}.sig`));
    if (!artifact) throw new Error(`缺少更新签名：${artifacts[0]}.sig`);

    const signaturePath = `${artifact}.sig`;
    const signature = fs.readFileSync(signaturePath, 'utf8').trim();
    if (!signature) throw new Error(`更新签名为空：${signaturePath}`);

    return [target, {
      signature,
      url: createAssetUrl(repository, tag, path.basename(artifact)),
    }];
  }));

  const resolvedNotes = typeof notes === 'string' && notes.trim()
    ? notes.trim()
    : (repositoryRoot
      ? collectReleaseNotes({ repositoryRoot, currentTag: tag, version })
      : `雨燕 SwiftVPN ${version} 更新`);

  const manifest = {
    version,
    notes: resolvedNotes,
    pub_date: publishedAt.toISOString(),
    platforms,
  };
  fs.writeFileSync(
    path.join(distDirectory, 'latest.json'),
    `${JSON.stringify(manifest, null, 2)}\n`,
    'utf8',
  );
  if (notesOutputPath) {
    fs.mkdirSync(path.dirname(notesOutputPath), { recursive: true });
    fs.writeFileSync(notesOutputPath, `${resolvedNotes}\n`, 'utf8');
  }
  return manifest;
};

/** 从命令行参数生成更新清单。 */
const runCli = () => {
  const args = process.argv.slice(2);
  let notesOutputPath;
  const positional = [];

  for (let index = 0; index < args.length; index += 1) {
    if (args[index] === '--notes-out') {
      notesOutputPath = args[index + 1];
      index += 1;
      continue;
    }
    positional.push(args[index]);
  }

  const [version, tag, repository, distDirectory = './dist-release'] = positional;
  if (!version || !tag || !repository) {
    throw new Error('Usage: node scripts/generate-update-manifest.js <version> <tag> <owner/repo> [dist-directory] [--notes-out <path>]');
  }
  generateUpdateManifest({
    version,
    tag,
    repository,
    distDirectory: path.resolve(distDirectory),
    notesOutputPath: notesOutputPath ? path.resolve(notesOutputPath) : undefined,
    repositoryRoot: process.cwd(),
  });
};

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  runCli();
}
