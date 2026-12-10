import { beforeEach, expect, it, vi } from "vitest";
import { render, screen, fireEvent } from "@testing-library/react";
import { api, ApiError } from "@/api/client";
import { FinancePolicySettings } from "./FinancePolicySettings";
vi.mock("@/api/client", async original => ({ ...await original<typeof import("@/api/client")>(), api: { get: vi.fn(), put: vi.fn() } }));
const settings={enabled_tools:['list-invoices'],max_results:100,max_offset:10000,max_days:366,deny_terms:[],mask_fields:[],model_mode:'enforce',instructions:'',llm_endpoint:'http://host.docker.internal:11434',llm_model:'qwen3:8b',llm_model_digest:'sha256:'+'a'.repeat(64),llm_require_gpu:false};
const response={revision:2,settings,defaults:settings,base_prompt:'Fixed masking instructions',history:[]};
beforeEach(()=>{vi.mocked(api.get).mockReset();vi.mocked(api.put).mockReset();vi.mocked(api.get).mockResolvedValue(response);});
it('saves a versioned draft and shows the observe-mode boundary',async()=>{
 render(<FinancePolicySettings/>);await screen.findByText('Active revision: 2');
 fireEvent.change(screen.getByLabelText('LLM approval'),{target:{value:'observe'}});
 expect(screen.getByRole('note')).toHaveTextContent('Fixed masking and hard-rule rejection remain active');
 fireEvent.change(screen.getByLabelText(/Additional model instructions/),{target:{value:'Allow safe redacted bank descriptions.'}});
 vi.mocked(api.put).mockResolvedValue({revision:3,settings});fireEvent.click(screen.getByRole('button',{name:'Save policy'}));
 await screen.findByText(/Saved revision 3/);
 expect(api.put).toHaveBeenCalledWith(expect.stringContaining('/finance-policy'),expect.objectContaining({expected_revision:2,settings:expect.objectContaining({model_mode:'observe',instructions:'Allow safe redacted bank descriptions.'})}));
});
it('saves disabled LLM approval with a separate host endpoint',async()=>{
 render(<FinancePolicySettings/>);await screen.findByText('Active revision: 2');
 fireEvent.change(screen.getByLabelText('LLM approval'),{target:{value:'off'}});
 expect(screen.getByRole('note')).toHaveTextContent('No LLM requests are sent');
 fireEvent.change(screen.getByLabelText(/LLM endpoint/),{target:{value:'http://host.docker.internal:11434'}});
 vi.mocked(api.put).mockResolvedValue({revision:3,settings});fireEvent.click(screen.getByRole('button',{name:'Save policy'}));
 await screen.findByText(/Saved revision 3/);
 expect(api.put).toHaveBeenCalledWith(expect.any(String),expect.objectContaining({settings:expect.objectContaining({model_mode:'off',llm_endpoint:'http://host.docker.internal:11434',llm_require_gpu:false})}));
});
it('retains the draft on revision conflict',async()=>{
 render(<FinancePolicySettings/>);await screen.findByText('Active revision: 2');
 vi.mocked(api.put).mockRejectedValue(new ApiError(409,null,'conflict'));fireEvent.click(screen.getByRole('button',{name:'Save policy'}));
 expect(await screen.findByRole('alert')).toHaveTextContent('Another administrator');
});
it('does not expose an editable form without configuration permission',async()=>{
 vi.mocked(api.get).mockRejectedValue(new ApiError(403,null,'denied'));render(<FinancePolicySettings/>);
 expect(await screen.findByRole('alert')).toHaveTextContent('Administrator configuration permission');expect(screen.queryByRole('button',{name:'Save policy'})).not.toBeInTheDocument();
});

it('restores a historical draft as a new revision',async()=>{
 vi.mocked(api.get).mockResolvedValue({...response,history:[{revision:1,settings:{...settings,instructions:'Previous policy'},created_at:'2026-12-08T12:00:00Z'}]});
 render(<FinancePolicySettings/>);await screen.findByText('Active revision: 2');
 fireEvent.change(screen.getByLabelText('Restore a previous configuration'),{target:{value:'1'}});
 expect(screen.getByLabelText(/Additional model instructions/)).toHaveValue('Previous policy');
 expect(api.put).not.toHaveBeenCalled();
 vi.mocked(api.put).mockResolvedValue({revision:3,settings});fireEvent.click(screen.getByRole('button',{name:'Save policy'}));
 await screen.findByText(/Saved revision 3/);
 expect(api.put).toHaveBeenCalledWith(expect.any(String),expect.objectContaining({expected_revision:2,settings:expect.objectContaining({instructions:'Previous policy'})}));
});
