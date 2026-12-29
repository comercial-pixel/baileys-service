import { createHmac } from "node:crypto";

const WEBHOOK_URL = "https://connect-flow-71c06c9b.base44.app/api/functions/growthInboundWebhook";
export const isGrowthSession = id => typeof id==="string" && /^remy-growth-[a-f0-9]{24}$/.test(id);
const delay = ms => new Promise(resolve=>setTimeout(resolve,ms));

export function signedHeaders(body,key,now=Date.now()){
  if(typeof key!=="string"||!(/^[a-f0-9]{64}$/).test(key))throw new Error("growth_webhook_signing_key_not_configured");
  const ts=String(Math.floor(now/1000));
  return {
    "Content-Type":"application/json",
    "X-Growth-Webhook-Timestamp":ts,
    "X-Growth-Webhook-Signature":createHmac("sha256",key).update("v1:"+ts+":").update(body).digest("hex"),
  };
}

// No unsigned fallback. Only newly isolated Growth sessions use this route.
export async function deliverGrowthWebhook(payload,{key=process.env.GROWTH_WEBHOOK_SIGNING_KEY,fetchImpl=fetch,sleep=delay}={}){
  if(!isGrowthSession(payload?.tenantSlug))throw new Error("invalid_growth_session");
  const body=JSON.stringify(payload);
  if(Buffer.byteLength(body,"utf8")>32768)throw new Error("growth_webhook_payload_too_large");
  for(let attempt=0;attempt<3;attempt++){
    const headers=signedHeaders(body,key);
    let res;
    try{res=await fetchImpl(WEBHOOK_URL,{method:"POST",headers,body,signal:AbortSignal.timeout(15000)});}
    catch(e){if(attempt===2)throw new Error("growth_webhook_network_failed");await sleep(700*(attempt+1));continue;}
    if(res.ok)return {ok:true,status:res.status};
    if(res.status!==429&&res.status<500)throw new Error("growth_webhook_rejected_"+res.status);
    if(attempt===2)throw new Error("growth_webhook_unavailable_"+res.status);
    await sleep(700*(attempt+1));
  }
  throw new Error("growth_webhook_failed");
}
