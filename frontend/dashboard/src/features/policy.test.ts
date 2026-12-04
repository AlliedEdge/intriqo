import { afterEach, expect, it, vi } from 'vitest'
import { policyApi, reportPayloads, type Review } from './policy'
afterEach(()=>{vi.restoreAllMocks();vi.unstubAllGlobals()})
it('submits only the server-provided binding and explicit disposition', async()=>{
  const fetch=vi.fn().mockResolvedValue({ok:true,status:200,json:async()=>({status:'APPROVED',execution_permitted:false})})
  vi.stubGlobal('fetch',fetch);vi.stubGlobal('sessionStorage',{getItem:()=>null})
  const review={approval_id:'review/a',action_request_hash:'a',policy_hash:'p',context_hash:'c'} as Review
  await policyApi.submit(review,'APPROVE')
  expect(fetch).toHaveBeenCalledWith('/api/v1/policies/approvals/review%2Fa/review',expect.objectContaining({method:'POST',body:JSON.stringify({action_request_hash:'a',policy_hash:'p',context_hash:'c',choice:'APPROVE'})}))
})
it('evaluates persisted finding proposals without accepting browser facts',async()=>{
  const fetch=vi.fn().mockResolvedValue({ok:true,status:201,json:async()=>({items:[]})})
  vi.stubGlobal('fetch',fetch);vi.stubGlobal('sessionStorage',{getItem:()=>null})
  await policyApi.evaluate('finding/a')
  expect(fetch).toHaveBeenCalledWith('/api/v1/policies/findings/finding%2Fa/evaluate',expect.objectContaining({method:'POST'}))
})
it('keeps specialized reports separate from ordinary source observations',()=>{
  expect(reportPayloads([{attributes:{schema_version:'response_report.v1',actions:[]}},{attributes:{event_type:'PORT_SCAN'}},{attributes:null}])).toEqual([{schema_version:'response_report.v1',actions:[]}])
})
