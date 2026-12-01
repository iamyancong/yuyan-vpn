import type { Component } from 'vue';
import {
  CloudDownloadOutlined,
  LoadingOutlined,
  ThunderboltOutlined,
  WarningOutlined,
} from '@ant-design/icons-vue';

/** 更新状态枚举 */
export type UpdateStatus = 'idle' | 'downloading' | 'completed' | 'installing' | 'error';

/** 更新状态详情 */
export interface UpdateState {
  /** 当前状态 */
  status: UpdateStatus;
  /** 下载进度 (0-100) */
  progress: number;
  /** 错误信息 */
  error: string | null;
  /** 已下载字节数 */
  downloadedBytes: number;
  /** 文件总字节数 */
  totalBytes: number | null;
  /** 当前平均下载速度 */
  bytesPerSecond: number;
  /** 预计剩余秒数 */
  remainingSeconds: number | null;
}

/** 各状态下的胶囊展示配置 */
export interface CapsuleConfig {
  /** 状态图标组件 */
  icon: Component;
  /** 默认显示文案 */
  label: string;
  /** 是否可点击 */
  clickable: boolean;
  /** CSS 修饰类名 */
  className: string;
}

/** 状态映射：胶囊展示配置表 */
export const STATUS_CONFIG_MAP: Record<UpdateStatus, CapsuleConfig> = {
  idle: {
    icon: CloudDownloadOutlined,
    label: '更新',
    clickable: true,
    className: 'status-idle',
  },
  downloading: {
    icon: CloudDownloadOutlined,
    label: '正在下载...',
    clickable: false,
    className: 'status-downloading',
  },
  completed: {
    icon: ThunderboltOutlined,
    label: '新版本已就绪，点击安装',
    clickable: true,
    className: 'status-completed',
  },
  installing: {
    icon: LoadingOutlined,
    label: '正在安装更新...',
    clickable: false,
    className: 'status-installing',
  },
  error: {
    icon: WarningOutlined,
    label: '更新下载失败，点击重试',
    clickable: true,
    className: 'status-error',
  },
};

/** 自动更新检测兜底轮询间隔（6 小时） */
export const AUTO_CHECK_INTERVAL_MS = 6 * 60 * 60 * 1000;

/** 首次启动延迟检测（2 秒） */
export const INITIAL_CHECK_DELAY_MS = 2000;

/** 窗口聚焦或由后台切回前台时的更新检测节流冷却期（30 分钟） */
export const WAKE_CHECK_COOLDOWN_MS = 30 * 60 * 1000;

/** 断网恢复（online）后的最短检查冷却期（60 秒） */
export const ONLINE_RECOVERY_CHECK_COOLDOWN_MS = 60 * 1000;

/** 已验签安装包在此时间窗口内点击安装可跳过远程复核（30 分钟） */
export const INSTALL_REVALIDATION_FRESH_MS = 30 * 60 * 1000;

/** 超过新鲜窗口时点击安装的短超时软复核上限（3.5 秒） */
export const INSTALL_SOFT_REVALIDATION_TIMEOUT_MS = 3500;

/** 静默下载失败后的阶梯重试间隔（毫秒） */
export const SILENT_DOWNLOAD_RETRY_DELAYS_MS = [
  60 * 1000,
  5 * 60 * 1000,
  15 * 60 * 1000,
] as const;

/** 将字节速率格式化为简洁的可读字符串。 */
export const formatTransferSpeed = (bytesPerSecond: number): string => {
  if (!Number.isFinite(bytesPerSecond) || bytesPerSecond <= 0) return '';
  if (bytesPerSecond >= 1024 * 1024) {
    return `${(bytesPerSecond / (1024 * 1024)).toFixed(1)} MB/s`;
  }
  return `${Math.max(1, Math.round(bytesPerSecond / 1024))} KB/s`;
};
