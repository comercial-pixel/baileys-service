import { test } from "node:test";
import assert from "node:assert/strict";
import { createHmac } from "node:crypto";
import { isGrowthSession,signedHeaders,deliverGrowthWebhook } from "../growthWebhook.js";

const key="a".repeat(64),slug="remy-growth-0123456789abcdef01234567";

test("scope excludes legacy sessions",()=>{assert.equal(isGrowthSession(slug),true);assert.equal(isGrowthSession("minha-loja"),false);assert.equal(isGrowthSession("remy-growth-other"),false);});
test("signature covers timestamp and exact request bytes",()=>{const body=JSON.stringify({event:"probe",tenantSlug:slug}),ts="1700000000";const h=signedHeaders(body,key,1700000000000);assert.equal(h["X-Growth-Webhook-Timestamp"],ts);assert.equal(h["X-Growth-Webhook-Signature"],createHmac("sha256",key).update("v1:"+ts+":"+body).digest("hex"));assert.notEqual(h["X-Growth-Webhook-Signature"],signedHeaders(body+" ",key,1700000000000)["X-Growth-Webhook-Signature"]);});
test("no secret and no legacy calls",async()=>{let calls=0;const fetchImpl=async()=>{calls++;};await assert.rejects(deliverGrowthWebhook({tenantSlug:slug},{key:"",fetchImpl}),/not_configured/);await assert.rejects(deliverGrowthWebhook({tenantSlug:"teste1"},{key,fetchImpl}),/invalid_growth_session/);assert.equal(calls,0);});
test("signed delivery and bounded retry use same event body",async()=>{const attempts=[];const payload={event:"message",tenantSlug:slug,messageId:"id-01",text:"teste"};const result=await deliverGrowthWebhook(payload,{key,sleep:async()=>{},fetchImpl:async(url,req)=>{attempts.push({url,req});return attempts.length===1?{ok:false,status:503}:{ok:true,status:200};}});assert.equal(result.ok,true);assert.equal(attempts.length,2);assert.equal(attempts[0].req.body,attempts[1].req.body);assert.match(attempts[0].url,/growthInboundWebhook$/);assert.equal(attempts[1].req.headers["X-Growth-Webhook-Signature"].length,64);});
test("permanent rejection does not fall back",async()=>{let calls=0;await assert.rejects(deliverGrowthWebhook({event:"probe",tenantSlug:slug},{key,sleep:async()=>{},fetchImpl:async()=>{calls++;return {ok:false,status:401};}}),/rejected_401/);assert.equal(calls,1);});
