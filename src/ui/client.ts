import type { ExtensionToBgMessage } from '../core/messaging/protocol';

interface BgResult<T> {
  ok: boolean;
  data?: T;
  error?: string;
}

export async function sendExtensionMessage<T>(msg: ExtensionToBgMessage): Promise<T> {
  const resp = (await chrome.runtime.sendMessage(msg)) as BgResult<T>;
  if (!resp || !resp.ok) {
    throw new Error(resp?.error || 'ZeroLatch background request failed');
  }
  return resp.data as T;
}
