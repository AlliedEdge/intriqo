import { renderToStaticMarkup } from 'react-dom/server'
import { MemoryRouter } from 'react-router-dom'
import { expect, it, vi } from 'vitest'
import type { Finding } from '@/types/api'
import { SpecialistWorkflow } from './SpecialistWorkflow'
vi.mock('@/app/providers/AuthProvider',()=>({useAuth:()=>({user:{role:'ANALYST'}})}))
it('renders hypotheses, risk and no-execution boundaries without treating source text as markup',()=>{
 const finding={finding_id:'f',evidence:[{attributes:{schema_version:'correlation_graph.v1',timeline:[{event_type:'<script>alert(1)</script>',ordering:'UNKNOWN'}],relationships:[{source:'e1',target:'e2',relationship_type:'TEMPORALLY_ADJACENT',classification:'WEAKLY_RELATED'}]}},{attributes:{schema_version:'response_report.v1',actions:[{action_type:'BLOCK_IP',recommendation_status:'NOT_RECOMMENDED',execution_support:'UNSUPPORTED',human_approval_required:true,operational_risk:'HIGH',security_risk:'HIGH'}]}}]} as unknown as Finding
 const html=renderToStaticMarkup(<MemoryRouter><SpecialistWorkflow finding={finding}/></MemoryRouter>)
 expect(html).toContain('ALLOW does not mean executed')
 expect(html).toContain('NOT_RECOMMENDED')
 expect(html).toContain('TEMPORALLY_ADJACENT')
 expect(html).toContain('Unknown time')
 expect(html).not.toContain('<script>')
 expect(html).toContain('&lt;script&gt;')
 expect(html).toContain('No policy records loaded. This does not grant authorization.')
})
