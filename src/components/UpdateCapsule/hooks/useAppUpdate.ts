import { computed, onMounted, onUnmounted, ref } from 'vue';
import { Channel, invoke } from '@tauri-apps/api/core';
import { relaunch } from '@tauri-apps/plugin-process';
import { message } from 'ant-design-vue';
import { isTauri } from '@/utils/env';
import { detectPlatform } from '@/utils/platformDetect';
import type { UpdateState } from '../constant';
import {
  AUTO_CHECK_INTERVAL_MS,
  INITIAL_CHECK_DELAY_MS,
  INSTALL_REVALIDATION_FRESH_MS,
  INSTALL_SOFT_REVALIDATION_TIMEOUT_MS,
  ONLINE_RECOVERY_CHECK_COOLDOWN_MS,
  SILENT_DOWNLOAD_RETRY_DELAYS_MS,
  WAKE_CHECK_COOLDOWN_MS,
} from '../constant';

/** Rust 多源检查命令返回的受管更新元数据。 */
interface ManagedUpdateMetadata {
  rid: number;
  currentVersion: string;
  version: string;
  date?: string | null;
  body?: string | null;
  rawJson: Record<string, unknown>;
  source: string;
}

/** Rust 多源下载命令推送的进度事件。 */
type ManagedDownloadEvent =
  | { event: 'Started'; data: { contentLength?: number | null; source: string } }
  | { event: 'Progress'; data: { chunkLength: number } }
  | { event: 'Finished' };

/** 是否展示已完成验签、可由用户安装的更新胶囊。 */
const hasUpdate = ref(false);
/** 手动触发更新后是否在顶部胶囊展示下载进度或失败重试入口。 */
const showProgressCapsule = ref(false);
/** 当前是否正在请求更新清单。 */
const checkingUpdate = ref(false);
/** 最新可用版本号。 */
const latestVersion = ref('');
/** 最新版本发布说明。 */
const updateLogs = ref('');
/** 更新胶囊共享状态。 */
const updateState = ref<UpdateState>({
  status: 'idle',
  progress: 0,
  error: null,
  downloadedBytes: 0,
  totalBytes: null,
  bytesPerSecond: 0,
  remainingSeconds: null,
});
/** 下载进度百分比。 */
const updatePercent = computed(() => updateState.value.progress);
/** 顶部胶囊是否可见：就绪态始终展示；下载中/失败态仅在用户手动触发后展示。 */
const capsuleVisible = computed(() => (
  hasUpdate.value
  || (
    showProgressCapsule.value
    && (updateState.value.status === 'downloading' || updateState.value.status === 'error')
  )
));

/** Rust 侧托管的待安装更新元数据。 */
let pendingUpdate: ManagedUpdateMetadata | null = null;
/** Rust 侧托管的已通过 Ed25519 验签的安装包字节句柄。 */
let pendingBytesRid: number | null = null;
/** 上次确认远程清单或完成签名校验的时间戳（毫秒）。 */
let lastValidatedAt = 0;
/** 上次发起更新检查的时间戳（毫秒），用于唤醒/聚焦节流。 */
let lastCheckAttemptAt = 0;
/** 当前更新资源代次，用于丢弃已过期的异步下载结果。 */
let updateResourceGeneration = 0;
/** 当前下载尝试代次，用于丢弃重试前的异步进度。 */
let downloadAttemptGeneration = 0;
/** 当前更新检查代次，用于隔离安装动作开始前的迟到请求。 */
let updateCheckGeneration = 0;
/** 当前更新资源已执行的静默重试次数。 */
let silentDownloadRetryCount = 0;
/** 静默下载重试定时器。 */
let silentDownloadRetryTimer: ReturnType<typeof setTimeout> | null = null;
/** 自动检查定时器。 */
let autoUpdateInterval: ReturnType<typeof setInterval> | null = null;
/** 首次检查延时器。 */
let initialCheckTimer: ReturnType<typeof setTimeout> | null = null;
/** macOS/托盘系统菜单事件清理函数。 */
let unlistenMenuCheckUpdate: (() => void) | null = null;
/** 当前使用更新单例的组件数量。 */
let instanceCount = 0;

/** 将未知异常转换为可展示的中文错误。 */
const getErrorMessage = (error: unknown): string => {
  if (error instanceof Error) return error.message;
  return String(error || '未知错误');
};

/** 为界面和提示统一补齐版本号的 `v` 前缀。 */
const formatVersion = (version: string): string => {
  if (!version) return '';
  return version.startsWith('v') ? version : `v${version}`;
};

/** 重置下载统计并进入指定状态。 */
const resetUpdateState = (
  status: UpdateState['status'],
  error: string | null = null,
) => {
  updateState.value = {
    status,
    progress: 0,
    error,
    downloadedBytes: 0,
    totalBytes: null,
    bytesPerSecond: 0,
    remainingSeconds: null,
  };
};

/** 清除等待中的静默下载重试。 */
const clearSilentDownloadRetry = () => {
  if (silentDownloadRetryTimer) clearTimeout(silentDownloadRetryTimer);
  silentDownloadRetryTimer = null;
};

/** 安全释放 Rust 侧托管的更新元数据或安装包字节句柄。 */
const disposeUpdateResources = async (
  updateRid: number | null,
  bytesRid: number | null = null,
) => {
  if (updateRid === null && bytesRid === null) return;
  try {
    await invoke('dispose_app_update', {
      updateRid,
      bytesRid,
    });
  } catch (error) {
    console.warn('[Update] 释放更新资源失败:', error);
  }
};

/**
 * 从更新清单中提取更新资产身份。
 * 同版本资产的 URL 或签名发生变化时必须重新下载，不能复用旧字节资源。
 */
const getUpdateAssetFingerprint = (update: ManagedUpdateMetadata): string => {
  const rawJson = update.rawJson;
  const platforms = rawJson?.platforms;
  if (platforms && typeof platforms === 'object') {
    const assets = Object.entries(platforms as Record<string, unknown>)
      .sort(([left], [right]) => left.localeCompare(right))
      .map(([platform, value]) => {
        const asset = value && typeof value === 'object'
          ? value as Record<string, unknown>
          : {};
        return [platform, asset.url ?? '', asset.signature ?? ''];
      });
    return JSON.stringify(assets);
  }
  return JSON.stringify([rawJson?.url ?? '', rawJson?.signature ?? '']);
};

/** 判断两次清单检查是否指向完全相同的签名更新资源。 */
const isSameUpdateResource = (
  left: ManagedUpdateMetadata,
  right: ManagedUpdateMetadata,
): boolean => {
  return left.version === right.version
    && getUpdateAssetFingerprint(left) === getUpdateAssetFingerprint(right);
};

/** 用最新清单资源替换当前待安装资源。 */
const replacePendingUpdate = async (update: ManagedUpdateMetadata) => {
  const previousUpdateRid = pendingUpdate?.rid ?? null;
  const previousBytesRid = pendingBytesRid;
  pendingUpdate = update;
  pendingBytesRid = null;
  lastValidatedAt = Date.now();
  updateResourceGeneration += 1;
  downloadAttemptGeneration += 1;
  silentDownloadRetryCount = 0;
  clearSilentDownloadRetry();
  hasUpdate.value = false;
  latestVersion.value = update.version;
  updateLogs.value = update.body || '无更新内容描述。';
  resetUpdateState('idle');
  await disposeUpdateResources(previousUpdateRid, previousBytesRid);
};

/** 清理当前待安装资源和所有相关展示状态。 */
const clearPendingUpdate = async () => {
  const previousUpdateRid = pendingUpdate?.rid ?? null;
  const previousBytesRid = pendingBytesRid;
  pendingUpdate = null;
  pendingBytesRid = null;
  lastValidatedAt = 0;
  updateResourceGeneration += 1;
  downloadAttemptGeneration += 1;
  silentDownloadRetryCount = 0;
  clearSilentDownloadRetry();
  hasUpdate.value = false;
  showProgressCapsule.value = false;
  latestVersion.value = '';
  updateLogs.value = '';
  resetUpdateState('idle');
  await disposeUpdateResources(previousUpdateRid, previousBytesRid);
};

/** 判断异步下载回调是否仍属于当前资源和当前尝试。 */
const isCurrentDownloadAttempt = (
  update: ManagedUpdateMetadata,
  resourceGeneration: number,
  attemptGeneration: number,
) => {
  return pendingUpdate === update
    && resourceGeneration === updateResourceGeneration
    && attemptGeneration === downloadAttemptGeneration;
};

/** 根据多源下载事件更新进度、速度和预计剩余时间；切源重下时自动归零。 */
const createDownloadProgressHandler = (
  update: ManagedUpdateMetadata,
  resourceGeneration: number,
  attemptGeneration: number,
) => {
  let startedAt = performance.now();

  return (event: ManagedDownloadEvent) => {
    if (!isCurrentDownloadAttempt(update, resourceGeneration, attemptGeneration)) return;
    if (event.event === 'Started') {
      startedAt = performance.now();
      updateState.value.downloadedBytes = 0;
      updateState.value.totalBytes = event.data.contentLength ?? null;
      updateState.value.progress = 0;
      updateState.value.bytesPerSecond = 0;
      updateState.value.remainingSeconds = null;
      return;
    }
    if (event.event === 'Progress') {
      updateState.value.downloadedBytes += event.data.chunkLength;
      const elapsedSeconds = Math.max((performance.now() - startedAt) / 1000, 0.001);
      const speed = Math.round(updateState.value.downloadedBytes / elapsedSeconds);
      const total = updateState.value.totalBytes;
      updateState.value.bytesPerSecond = speed;
      updateState.value.progress = total
        ? Math.min(99, Math.round((updateState.value.downloadedBytes / total) * 100))
        : 0;
      updateState.value.remainingSeconds = total && speed > 0
        ? Math.max(0, Math.ceil((total - updateState.value.downloadedBytes) / speed))
        : null;
      return;
    }
    updateState.value.progress = 100;
    updateState.value.remainingSeconds = 0;
    updateState.value.bytesPerSecond = 0;
  };
};

/** 安排下一次静默下载重试，自动失败期间不展示错误胶囊。 */
const scheduleSilentDownloadRetry = (
  update: ManagedUpdateMetadata,
  resourceGeneration: number,
) => {
  const retryDelay = SILENT_DOWNLOAD_RETRY_DELAYS_MS[silentDownloadRetryCount];
  if (retryDelay === undefined || pendingUpdate !== update) return;

  silentDownloadRetryCount += 1;
  clearSilentDownloadRetry();
  silentDownloadRetryTimer = setTimeout(() => {
    silentDownloadRetryTimer = null;
    if (pendingUpdate !== update || resourceGeneration !== updateResourceGeneration) return;
    void triggerUpdateDownload(false);
  }, retryDelay);
};

/** 通过 Rust 多源回退命令在后台下载并强制验证官方 Ed25519 签名。 */
const triggerUpdateDownload = async (manual = false) => {
  const update = pendingUpdate;
  if (!update) return;
  if (updateState.value.status === 'downloading') {
    if (manual) showProgressCapsule.value = true;
    return;
  }
  if (updateState.value.status === 'installing') {
    if (manual) message.info('正在安装更新，请稍候');
    return;
  }

  if (manual) {
    silentDownloadRetryCount = 0;
    showProgressCapsule.value = true;
  }
  clearSilentDownloadRetry();
  hasUpdate.value = false;
  resetUpdateState('downloading');
  const previousBytesRid = pendingBytesRid;
  pendingBytesRid = null;
  if (previousBytesRid !== null) {
    await disposeUpdateResources(null, previousBytesRid);
  }

  const resourceGeneration = updateResourceGeneration;
  const attemptGeneration = ++downloadAttemptGeneration;
  const channel = new Channel<ManagedDownloadEvent>();
  channel.onmessage = createDownloadProgressHandler(update, resourceGeneration, attemptGeneration);

  try {
    const bytesRid = await invoke<number>('download_app_update', {
      updateRid: update.rid,
      onEvent: channel,
      timeoutMs: 10 * 60 * 1000,
    });
    if (!isCurrentDownloadAttempt(update, resourceGeneration, attemptGeneration)) {
      await disposeUpdateResources(null, bytesRid);
      return;
    }

    pendingBytesRid = bytesRid;
    lastValidatedAt = Date.now();
    updateState.value.status = 'completed';
    updateState.value.progress = 100;
    updateState.value.error = null;
    showProgressCapsule.value = false;
    hasUpdate.value = true;
    silentDownloadRetryCount = 0;
    console.info(`[Update] 雨燕 ${formatVersion(latestVersion.value)} 已完成多源下载并通过签名校验`);
    if (manual) {
      message.success(`新版本 ${formatVersion(latestVersion.value)} 已准备完成，请点击顶部胶囊安装`);
    }
  } catch (error) {
    if (!isCurrentDownloadAttempt(update, resourceGeneration, attemptGeneration)) return;
    const errorMessage = getErrorMessage(error);
    resetUpdateState('error', errorMessage);
    hasUpdate.value = false;
    console.error('[Update] 更新包下载或签名校验失败:', error);
    if (manual) message.error(`更新包准备失败：${errorMessage}`);
    scheduleSilentDownloadRetry(update, resourceGeneration);
  }
};

/**
 * 安装前智能软复核：
 * - 距上次确认/验签 <= 30 分钟时跳过联网等待，直接安装本地已验签资源；
 * - 超过 30 分钟时做一次 3.5 秒短超时软复核，仅在远端明确撤回或存在更新版本时拦截，
 *   纯网络抖动不阻断本地已通过 Ed25519 验签的安装包。
 */
const revalidateReadyUpdate = async (): Promise<boolean> => {
  const currentUpdate = pendingUpdate;
  const currentGeneration = updateResourceGeneration;
  if (!currentUpdate || pendingBytesRid === null) return false;

  if (lastValidatedAt > 0 && Date.now() - lastValidatedAt <= INSTALL_REVALIDATION_FRESH_MS) {
    return true;
  }

  message.loading({
    content: `正在快速确认 ${formatVersion(latestVersion.value)} 更新状态...`,
    duration: 0,
    key: 'app-update-install',
  });

  try {
    const refreshedUpdate = await invoke<ManagedUpdateMetadata | null>('check_app_update', {
      timeoutMs: INSTALL_SOFT_REVALIDATION_TIMEOUT_MS,
    });

    if (!refreshedUpdate) {
      await clearPendingUpdate();
      message.warning({
        content: '该更新版本已撤回或不再适用，已清理本机更新资源',
        key: 'app-update-install',
      });
      return false;
    }

    if (
      pendingUpdate === currentUpdate
      && currentGeneration === updateResourceGeneration
      && isSameUpdateResource(currentUpdate, refreshedUpdate)
    ) {
      updateLogs.value = refreshedUpdate.body || updateLogs.value;
      lastValidatedAt = Date.now();
      await disposeUpdateResources(refreshedUpdate.rid);
      return true;
    }

    await replacePendingUpdate(refreshedUpdate);
    showProgressCapsule.value = true;
    message.info({
      content: `检测到更新版本 ${formatVersion(latestVersion.value)}，正在准备最新安装包`,
      key: 'app-update-install',
    });
    void triggerUpdateDownload(true);
    return false;
  } catch (error) {
    console.warn('[Update] 安装前软复核网络超时或不可达，已放行本地通过 Ed25519 验签的安装包:', error);
    return true;
  }
};

/** 安装已验证的更新包并安全重启应用。 */
const installReadyUpdate = async () => {
  if (!pendingUpdate || pendingBytesRid === null || updateState.value.status !== 'completed') return;

  updateCheckGeneration += 1;
  updateState.value.status = 'installing';
  updateState.value.error = null;
  hasUpdate.value = false;
  showProgressCapsule.value = false;

  if (!await revalidateReadyUpdate()) return;

  let vpnCleanupCompleted = false;
  try {
    const installableUpdate = pendingUpdate;
    const installableBytesRid = pendingBytesRid;
    if (!installableUpdate || installableBytesRid === null) {
      throw new Error('已验证更新资源已失效，请重新检查更新');
    }
    message.loading({
      content: '正在安全断开 VPN 并安装更新...',
      duration: 0,
      key: 'app-update-install',
    });
    await invoke('prepare_app_update_install');
    vpnCleanupCompleted = true;
    await invoke('install_app_update', {
      updateRid: installableUpdate.rid,
      bytesRid: installableBytesRid,
    });
    pendingBytesRid = null;
    message.success({
      content: '更新安装完成，正在重启雨燕...',
      duration: 2,
      key: 'app-update-install',
    });
    if (detectPlatform().platform !== 'windows') {
      await relaunch();
    }
  } catch (error) {
    if (vpnCleanupCompleted) {
      await invoke('cancel_app_update_install_preparation').catch((cancelError) => {
        console.error('[Update] 恢复 VPN 连接门禁失败:', cancelError);
      });
    }
    const errorMessage = getErrorMessage(error);
    updateState.value.status = 'completed';
    updateState.value.error = errorMessage;
    hasUpdate.value = true;
    message.error({
      content: `更新安装失败：${errorMessage}`,
      duration: 6,
      key: 'app-update-install',
    });
  }
};

/**
 * 使用多源回退策略检查新版本。
 * @param manual 是否由用户手动触发
 */
const checkAppUpdate = async (manual = false) => {
  if (!isTauri()) return;
  if (checkingUpdate.value) {
    if (manual) message.info('正在检查更新，请稍候');
    return;
  }
  if (updateState.value.status === 'downloading') {
    if (manual) {
      showProgressCapsule.value = true;
      message.info(`新版本 ${formatVersion(latestVersion.value)} 正在下载，顶部胶囊可查看实时进度`);
    }
    return;
  }
  if (updateState.value.status === 'installing') {
    if (manual) message.info('正在安装更新，请稍候');
    return;
  }

  lastCheckAttemptAt = Date.now();
  checkingUpdate.value = true;
  const checkGeneration = ++updateCheckGeneration;
  const hideLoading = manual ? message.loading('正在检查更新...', 0) : null;
  try {
    const foundUpdate = await invoke<ManagedUpdateMetadata | null>('check_app_update', {
      timeoutMs: 15_000,
    });
    if (checkGeneration !== updateCheckGeneration) {
      await disposeUpdateResources(foundUpdate?.rid ?? null);
      return;
    }
    if (!foundUpdate) {
      await clearPendingUpdate();
      if (manual) message.success('当前已是最新版本');
      return;
    }

    if (pendingUpdate && isSameUpdateResource(pendingUpdate, foundUpdate)) {
      updateLogs.value = foundUpdate.body || updateLogs.value;
      lastValidatedAt = Date.now();
      await disposeUpdateResources(foundUpdate.rid);
      if (updateState.value.status === 'completed' && pendingBytesRid !== null) {
        hasUpdate.value = true;
        if (manual) {
          message.success(`新版本 ${formatVersion(latestVersion.value)} 已准备完成，请点击顶部胶囊安装`);
        }
        return;
      }
      if (manual) {
        message.info(`发现新版本 ${formatVersion(latestVersion.value)}，正在下载安装包`);
      }
      void triggerUpdateDownload(manual);
      return;
    }

    await replacePendingUpdate(foundUpdate);
    if (manual) {
      message.info(`发现新版本 ${formatVersion(latestVersion.value)}，正在下载安装包`);
    }
    void triggerUpdateDownload(manual);
  } catch (error) {
    const errorMessage = getErrorMessage(error);
    console.error('[Update] 检查更新失败:', error);
    if (manual) message.error(`检查更新失败：${errorMessage}`);
  } finally {
    hideLoading?.();
    checkingUpdate.value = false;
  }
};

/** 在窗口切回前台或网络恢复时按冷却期节流触发静默更新检查。 */
const triggerThrottledWakeCheck = (cooldownMs: number) => {
  if (!isTauri()) return;
  if (typeof document !== 'undefined' && document.visibilityState === 'hidden') return;
  if (checkingUpdate.value) return;
  if (updateState.value.status === 'downloading' || updateState.value.status === 'installing') {
    return;
  }
  if (Date.now() - lastCheckAttemptAt < cooldownMs) return;
  void checkAppUpdate(false);
};

/** 窗口切回可见时触发节流检测。 */
const handleVisibilityChange = () => {
  if (document.visibilityState === 'visible') {
    triggerThrottledWakeCheck(WAKE_CHECK_COOLDOWN_MS);
  }
};

/** 窗口重新获得焦点时触发节流检测。 */
const handleWindowFocus = () => {
  triggerThrottledWakeCheck(WAKE_CHECK_COOLDOWN_MS);
};

/** 系统网络恢复在线时快速补检一次（受 60 秒冷却保护）。 */
const handleNetworkOnline = () => {
  triggerThrottledWakeCheck(ONLINE_RECOVERY_CHECK_COOLDOWN_MS);
};

/** 处理胶囊动作：就绪态安装、失败态重试。 */
const handleCapsuleClick = () => {
  if (updateState.value.status === 'completed') {
    void installReadyUpdate();
    return;
  }
  if (updateState.value.status === 'error') {
    if (pendingUpdate) {
      void triggerUpdateDownload(true);
    } else {
      void checkAppUpdate(true);
    }
    return;
  }
  if (updateState.value.status === 'installing') {
    message.info('正在安装更新并准备重启，请稍候');
  }
};

/** 处理菜单「检查更新」。 */
const handleCheckUpdateClick = () => {
  if (hasUpdate.value && updateState.value.status === 'completed') {
    message.success(`新版本 ${formatVersion(latestVersion.value)} 已准备完成，请点击顶部胶囊安装`);
    return;
  }
  if (pendingUpdate && updateState.value.status === 'downloading') {
    showProgressCapsule.value = true;
    message.info(`新版本 ${formatVersion(latestVersion.value)} 正在下载，顶部胶囊可查看实时进度`);
    return;
  }
  if (pendingUpdate && updateState.value.status === 'error') {
    void checkAppUpdate(true);
    return;
  }
  if (updateState.value.status === 'installing') {
    message.info('正在安装更新并准备重启，请稍候');
    return;
  }
  void checkAppUpdate(true);
};

/** 清理自动更新生命周期资源与事件监听。 */
const clearUpdateLifecycle = () => {
  if (initialCheckTimer) clearTimeout(initialCheckTimer);
  if (autoUpdateInterval) clearInterval(autoUpdateInterval);
  initialCheckTimer = null;
  autoUpdateInterval = null;
  clearSilentDownloadRetry();
  unlistenMenuCheckUpdate?.();
  unlistenMenuCheckUpdate = null;
  if (typeof document !== 'undefined') {
    document.removeEventListener('visibilitychange', handleVisibilityChange);
  }
  if (typeof window !== 'undefined') {
    window.removeEventListener('focus', handleWindowFocus);
    window.removeEventListener('online', handleNetworkOnline);
  }
};

/**
 * 自动更新单例 Composable。
 * @description 自动检查、后台下载和签名校验保持静默；手动检查时胶囊展示实时进度，验签就绪后统一展示安装入口。
 */
export const useAppUpdate = () => {
  onMounted(() => {
    instanceCount += 1;
    if (instanceCount !== 1 || !isTauri()) return;

    import('@tauri-apps/api/event').then(({ listen }) => {
      listen('menu-check-update', handleCheckUpdateClick).then((unlisten) => {
        unlistenMenuCheckUpdate = unlisten;
      });
    });
    if (typeof document !== 'undefined') {
      document.addEventListener('visibilitychange', handleVisibilityChange);
    }
    if (typeof window !== 'undefined') {
      window.addEventListener('focus', handleWindowFocus);
      window.addEventListener('online', handleNetworkOnline);
    }
    initialCheckTimer = setTimeout(() => {
      initialCheckTimer = null;
      void checkAppUpdate(false);
    }, INITIAL_CHECK_DELAY_MS);
    autoUpdateInterval = setInterval(() => void checkAppUpdate(false), AUTO_CHECK_INTERVAL_MS);
  });

  onUnmounted(() => {
    instanceCount = Math.max(0, instanceCount - 1);
    if (instanceCount === 0) clearUpdateLifecycle();
  });

  return {
    /** 是否展示已就绪更新确认入口 */
    hasUpdate,
    /** 顶部胶囊是否可见（含手动触发后的下载进度与失败重试态） */
    capsuleVisible,
    /** 当前更新状态 */
    updateState,
    /** 当前下载进度 */
    updatePercent,
    /** 最新版本号 */
    latestVersion,
    /** 更新说明 */
    updateLogs,
    /** 是否正在检查更新 */
    checkingUpdate,
    /** 手动或自动检查更新 */
    checkAppUpdate,
    /** 确认安装或重试下载 */
    handleCapsuleClick,
    /** 菜单检查更新 */
    handleCheckUpdateClick,
  };
};
