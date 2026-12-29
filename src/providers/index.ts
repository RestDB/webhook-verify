import { clerk as clerkRaw } from './clerk.js';
import { crystallize as crystallizeRaw } from './crystallize.js';
import { discord as discordRaw } from './discord.js';
import { github as githubRaw } from './github.js';
import { gitlab as gitlabRaw } from './gitlab.js';
import { homeassistant as homeassistantRaw } from './homeassistant.js';
import { hubspot as hubspotRaw } from './hubspot.js';
import { intercom as intercomRaw } from './intercom.js';
import { linear as linearRaw } from './linear.js';
import { mailchimp as mailchimpRaw } from './mailchimp.js';
import { paddle as paddleRaw } from './paddle.js';
import { segment as segmentRaw } from './segment.js';
import { sendgrid as sendgridRaw } from './sendgrid.js';
import { shopify as shopifyRaw } from './shopify.js';
import { slack as slackRaw } from './slack.js';
import { square as squareRaw } from './square.js';
import { stripe as stripeRaw } from './stripe.js';
import { svix as svixRaw } from './svix.js';
import { twilio as twilioRaw } from './twilio.js';
import { typeform as typeformRaw } from './typeform.js';
import { vercel as vercelRaw } from './vercel.js';
import { vipps as vippsRaw } from './vipps.js';
import { zendesk as zendeskRaw } from './zendesk.js';

import { guard } from '../utils/options.js';
import type { Provider, ProviderVerifier } from '../types.js';

// Each provider is wrapped so that malformed request input returns false and
// only programmer errors (WebhookConfigError) are thrown.
const clerk = guard(clerkRaw);
const crystallize = guard(crystallizeRaw);
const discord = guard(discordRaw);
const github = guard(githubRaw);
const gitlab = guard(gitlabRaw);
const homeassistant = guard(homeassistantRaw);
const hubspot = guard(hubspotRaw);
const intercom = guard(intercomRaw);
const linear = guard(linearRaw);
const mailchimp = guard(mailchimpRaw);
const paddle = guard(paddleRaw);
const segment = guard(segmentRaw);
const sendgrid = guard(sendgridRaw);
const shopify = guard(shopifyRaw);
const slack = guard(slackRaw);
const square = guard(squareRaw);
const stripe = guard(stripeRaw);
const svix = guard(svixRaw);
const twilio = guard(twilioRaw);
const typeform = guard(typeformRaw);
const vercel = guard(vercelRaw);
const vipps = guard(vippsRaw);
const zendesk = guard(zendeskRaw);

/**
 * Registry of all supported webhook providers. It has a null prototype, so
 * names such as 'constructor' or '__proto__' are not providers.
 */
export const providers: Record<Provider, ProviderVerifier> = Object.assign(Object.create(null), {
  clerk,
  crystallize,
  discord,
  github,
  gitlab,
  homeassistant,
  hubspot,
  intercom,
  linear,
  mailchimp,
  paddle,
  segment,
  sendgrid,
  shopify,
  slack,
  square,
  stripe,
  svix,
  twilio,
  typeform,
  vercel,
  vipps,
  zendesk,
}) as Record<Provider, ProviderVerifier>;

export {
  clerk,
  crystallize,
  discord,
  github,
  gitlab,
  homeassistant,
  hubspot,
  intercom,
  linear,
  mailchimp,
  paddle,
  segment,
  sendgrid,
  shopify,
  slack,
  square,
  stripe,
  svix,
  twilio,
  typeform,
  vercel,
  vipps,
  zendesk,
};
