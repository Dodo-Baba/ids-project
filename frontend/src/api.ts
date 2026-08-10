import type { Detection, Stats } from './types'

async function json<T>(res: Response): Promise<T> {
  if (!res.ok) {
    const body = await res.json().catch(() => ({}))
    throw new Error(body.detail ?? `Request failed: ${res.status}`)
  }
  return res.json()
}

export function listDetections(blocked?: boolean): Promise<Detection[]> {
  const query = blocked === undefined ? '' : `?blocked=${blocked}`
  return fetch(`/api/detections${query}`).then((res) => json(res))
}

export function getStats(): Promise<Stats> {
  return fetch('/api/stats').then((res) => json(res))
}

export function unblockDetection(id: string): Promise<Detection> {
  return fetch(`/api/detections/${id}/unblock`, { method: 'POST' }).then((res) => json(res))
}

export interface SimulateResult {
  attack: string
  returncode: number
  stdout: string
  stderr: string
}

export function simulateAttack(attack: string): Promise<SimulateResult> {
  return fetch(`/api/simulate/${attack}`, { method: 'POST' }).then((res) => json(res))
}
