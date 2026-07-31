export interface FlowKey {
  src_ip: string
  dst_ip: string
  src_port: number
  dst_port: number
  protocol: number
}

export interface Detection {
  id: string
  blocked_ip: string
  detection_type: 'ml_model' | 'port_scan_heuristic'
  blocked: boolean
  reviewed: boolean
  detected_at: string
  new_iptables_rule: boolean
  llm_reasoning: string | null
  confidence?: number
  features?: Record<string, number>
  flow_key?: FlowKey
  distinct_ports_contacted?: number
}

export interface Stats {
  total: number
  currently_blocked: number
  reviewed: number
}
