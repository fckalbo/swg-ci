import { useQuery } from '@tanstack/react-query'
import { api } from '@/shared/lib/api.js'

/**
 * GET /admin/endpoints/windows-agent (auditor and up): whether the Windows bundle can be
 * downloaded (`available`, `ca_available`, `reason`, `message`) and the data-plane enrolment
 * URL `enroll_server_url` (http://<SWG_DATA_IP>:8010). One query shared by the download
 * button and the enrolment panel.
 * @param {{ enabled?: boolean }} [opts]
 */
export function useWindowsAgentInfo({ enabled = true } = {}) {
  return useQuery({
    queryKey: ['admin', 'windows-agent'],
    queryFn: async () => {
      const { data } = await api.get('/admin/endpoints/windows-agent')
      return data
    },
    enabled,
    retry: false,
  })
}
