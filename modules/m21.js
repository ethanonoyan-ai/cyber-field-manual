/* Module 21: Cloud security
   Shared responsibility (Microsoft Learn matrix), IAM policy evaluation (AWS documentation), storage exposure,
   instance metadata, cloud audit logs, and an account audit lab. The account, users and resources are fictional;
   111122223333 is the example account ID AWS uses in its own documentation.
   Sources checked December 2026: AWS IAM policy evaluation logic and condition-key docs; S3 defaults (April 2023);
   EC2 IMDS defaults; CloudTrail event history; Azure activity log; Google Cloud Audit Logs; NSA/CISA Top Ten Cloud
   Security Mitigation Strategies (March 2024); Trivy advisory GHSA-69fq-xp46-6x23 (CVE-2026-33634). */
{
const {esc,h,$,$$}=CFM;
const SR='https://learn.microsoft.com/en-us/azure/security/fundamentals/shared-responsibility';
const EVAL='https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic.html';
const CKEYS='https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-keys.html';
const S3DEF='https://aws.amazon.com/about-aws/whats-new/2023/04/amazon-s3-security-best-practices-buckets-default';
const IMDS='https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/configuring-IMDS-new-instances.html';
const CT='https://docs.aws.amazon.com/awscloudtrail/latest/userguide/view-cloudtrail-events.html';
const AZ='https://learn.microsoft.com/en-us/azure/azure-monitor/fundamentals/activity-log';
const GCP='https://docs.cloud.google.com/logging/docs/audit';
const TOP10='https://media.defense.gov/2024/Mar/07/2003407860/-1/-1/0/CSI-CloudTop10-Mitigation-Strategies.PDF';
const AA='https://docs.aws.amazon.com/IAM/latest/UserGuide/what-is-access-analyzer.html';
const PROW='https://github.com/prowler-cloud/prowler';
const TRIVY='https://github.com/aquasecurity/trivy';
const TRIVYADV='https://github.com/aquasecurity/trivy/security/advisories/GHSA-69fq-xp46-6x23';
const CHECKOV='https://github.com/bridgecrewio/checkov';
const ATT=t=>`https://attack.mitre.org/techniques/${t}/`;

/* ---------- hero: shared responsibility ---------- */
const MODELS=['On-premises','IaaS','PaaS','SaaS'];
const SRM=[['Customer data','CCCC'],['Configurations and settings','CCCC'],['Identities and users','CCCC'],['Client devices','CCCS'],['Applications','CCSS'],['Network controls','CCSP'],['Operating system','CCPP'],['Physical hosts','CPPP'],['Physical network','CPPP'],['Physical datacenter','CPPP']];
const WHO={C:['You','var(--red)'],S:['Shared','var(--app)'],P:['Provider','var(--ip)']};
const EXM=['Your own server room','Virtual machines, disks, virtual networks','App hosting, managed databases, functions','Microsoft 365, Salesforce, Google Workspace'];
function hero(box){box.className='panel';
  box.innerHTML=`<h3>Who secures what?</h3><p class="mini" style="margin:0 0 8px">Pick a service model. The rows that stay red are yours, whatever the provider does.</p>
<div class="row" style="margin-bottom:8px">${MODELS.map((m,i)=>`<button type="button" class="toggle srb" data-i="${i}" style="min-width:0;padding:4px 12px;font-family:Inter,sans-serif;font-size:14px">${m}</button>`).join('')}</div>
<div class="srg" style="display:grid;gap:4px"></div><p class="fb srn" style="margin:8px 0 0"></p>
<p class="mini" style="margin:6px 0 0">Matrix from <a href="${SR}">Microsoft Learn: Shared responsibility in the cloud</a>. AWS and Google publish the same idea in their own words.</p>`;
  const show=i=>{$$('.srb',box).forEach(b=>b.classList.toggle('on',+b.dataset.i===i));
    $('.srg',box).innerHTML=SRM.map(([r,v])=>{const [w,c]=WHO[v[i]];return`<div style="display:flex;justify-content:space-between;gap:8px;padding:6px 10px;border-radius:6px;border-left:6px solid ${c};background:color-mix(in srgb,${c} 10%,var(--panel))"><span>${r}</span><b style="color:${c}">${w}</b></div>`}).join('');
    const n=SRM.filter(x=>x[1][i]==='C').length;$('.srn',box).innerHTML=`<b>${MODELS[i]}</b> (${EXM[i]}): you are fully responsible for ${n} of 10 areas. Data, configuration and identities are yours in every model, which is why most cloud breaches start with a setting or a credential, not the provider.`;return n};
  box.addEventListener('click',e=>{const b=e.target.closest('.srb');if(b)show(+b.dataset.i)});show(1);box._show=show}
const heroTest=box=>{const f=[],exp=[10,7,4,3];exp.forEach((n,i)=>{if(box._show(i)!==n)f.push(`shared responsibility: ${MODELS[i]} should give ${n} customer areas`)});box._show(1);return f};

/* ---------- IAM policy evaluation ---------- */
const ACCT='111122223333';
const REQ=[
 {id:'R1',who:'reporting app',a:'s3:GetObject',r:'arn:aws:s3:::acme-reports/2026/q3.pdf',ctx:{'aws:MultiFactorAuthPresent':'true','aws:SourceIp':'203.0.113.10'},d:'Read a report'},
 {id:'R2',who:'reporting app',a:'s3:PutObject',r:'arn:aws:s3:::acme-reports/2026/q3.pdf',ctx:{'aws:MultiFactorAuthPresent':'true','aws:SourceIp':'203.0.113.10'},d:'Overwrite a report'},
 {id:'R3',who:'reporting app',a:'s3:ListBucket',r:'arn:aws:s3:::acme-reports',ctx:{'aws:MultiFactorAuthPresent':'true','aws:SourceIp':'203.0.113.10'},d:'List the reports bucket'},
 {id:'R4',who:'reporting app',a:'s3:GetObject',r:'arn:aws:s3:::acme-payroll/2026-11.csv',ctx:{'aws:MultiFactorAuthPresent':'true','aws:SourceIp':'203.0.113.10'},d:'Read payroll'},
 {id:'R5',who:'admin, signed in with MFA',a:'ec2:TerminateInstances',r:`arn:aws:ec2:us-east-1:${ACCT}:instance/i-0abc1234def567890`,ctx:{'aws:MultiFactorAuthPresent':'true','aws:SourceIp':'203.0.113.10'},d:'Terminate a server'},
 {id:'R6',who:'admin\'s access key, no MFA',a:'ec2:TerminateInstances',r:`arn:aws:ec2:us-east-1:${ACCT}:instance/i-0abc1234def567890`,ctx:{'aws:SourceIp':'203.0.113.10'},d:'Terminate a server with a long-term key'},
 {id:'R7',who:'admin, signed in with MFA',a:'iam:CreateAccessKey',r:`arn:aws:iam::${ACCT}:user/admin`,ctx:{'aws:MultiFactorAuthPresent':'true','aws:SourceIp':'203.0.113.10'},d:'Create a new access key'},
 {id:'R8',who:'reporting app, from another network',a:'s3:GetObject',r:'arn:aws:s3:::acme-reports/2026/q3.pdf',ctx:{'aws:MultiFactorAuthPresent':'true','aws:SourceIp':'198.51.100.7'},d:'Read a report from an unknown address'}];
const wild=(pat,s,ci)=>{const re=new RegExp('^'+String(pat).replace(/[.+^${}()|[\]\\]/g,'\\$&').replace(/\*/g,'.*').replace(/\?/g,'.')+'$',ci?'i':'');return re.test(s)};
const arr=v=>v===undefined?[]:Array.isArray(v)?v:[v];
const ip4=s=>{const m=/^(\d+)\.(\d+)\.(\d+)\.(\d+)$/.exec(s);return m?m.slice(1).reduce((a,x)=>a*256+(+x),0):null};
const inCidr=(ip,c)=>{const [n,b='32']=String(c).split('/'),a=ip4(ip),base=ip4(n),bits=+b;if(a===null||base===null||!(bits>=0&&bits<=32))return false;const size=2**(32-bits);return Math.floor(a/size)===Math.floor(base/size)};
const OPS={
 StringEquals:(v,x)=>v===x, StringNotEquals:(v,x)=>v!==x, StringLike:(v,x)=>wild(x,v,false), StringEqualsIgnoreCase:(v,x)=>v.toLowerCase()===String(x).toLowerCase(),
 Bool:(v,x)=>String(v).toLowerCase()===String(x).toLowerCase(), IpAddress:(v,x)=>inCidr(v,x), NotIpAddress:(v,x)=>!inCidr(v,x)};
const NEG=new Set(['StringNotEquals','NotIpAddress']);
function condOk(cond,ctx){if(!cond)return true;if(typeof cond!=='object')throw new Error('Condition must be an object');
  for(const [op0,block] of Object.entries(cond)){const ifx=op0.endsWith('IfExists'),op=ifx?op0.slice(0,-8):op0;const fn=OPS[op];if(!fn)throw new Error(`Condition operator ${op0} is real but not supported in this simulator. Supported: ${Object.keys(OPS).join(', ')}, and their IfExists forms.`);
    for(const [k,vals] of Object.entries(block)){const v=ctx[k];
      if(v===undefined){if(ifx)continue;return false}
      const xs=arr(vals).map(String);const ok=NEG.has(op)?xs.every(x=>fn(v,x)):xs.some(x=>fn(v,x));if(!ok)return false}}
  return true}
function parsePolicy(txt){let p;try{p=JSON.parse(txt)}catch(e){throw new Error('Not valid JSON: '+e.message)}
  if(!p||typeof p!=='object')throw new Error('A policy is a JSON object');if(p.Version&&p.Version!=='2012-10-17')throw new Error('Version should be "2012-10-17" (the current policy language version)');
  const st=arr(p.Statement);if(!st.length)throw new Error('The policy needs a Statement');
  st.forEach((s,i)=>{const n=s.Sid||`statement ${i+1}`;if(!['Allow','Deny'].includes(s.Effect))throw new Error(`${n}: Effect must be "Allow" or "Deny"`);
    if(!s.Action===!s.NotAction)throw new Error(`${n}: give exactly one of Action or NotAction`);if(!s.Resource===!s.NotResource)throw new Error(`${n}: give exactly one of Resource or NotResource`)});
  return st}
function decide(st,q){const hit=s=>{const aOk=s.Action?arr(s.Action).some(a=>wild(a,q.a,true)):!arr(s.NotAction).some(a=>wild(a,q.a,true));
    const rOk=s.Resource?arr(s.Resource).some(r=>wild(r,q.r,false)):!arr(s.NotResource).some(r=>wild(r,q.r,false));return aOk&&rOk&&condOk(s.Condition,q.ctx)};
  const name=(s)=>s.Sid||`statement ${st.indexOf(s)+1}`;
  const deny=st.filter(s=>s.Effect==='Deny'&&hit(s));if(deny.length)return{d:'deny',by:deny.map(name)};
  const allow=st.filter(s=>s.Effect==='Allow'&&hit(s));if(allow.length)return{d:'allow',by:allow.map(name)};return{d:'implicit',by:[]}}
const PRE={
admin:`{
  "Version": "2012-10-17",
  "Statement": [
    { "Sid": "EverythingEverywhere", "Effect": "Allow", "Action": "*", "Resource": "*" }
  ]
}`,
reports:`{
  "Version": "2012-10-17",
  "Statement": [
    { "Sid": "ReadReports", "Effect": "Allow",
      "Action": ["s3:GetObject"],
      "Resource": "arn:aws:s3:::acme-reports/*" },
    { "Sid": "ListReports", "Effect": "Allow",
      "Action": "s3:ListBucket",
      "Resource": "arn:aws:s3:::acme-reports" }
  ]
}`,
office:`{
  "Version": "2012-10-17",
  "Statement": [
    { "Sid": "ReadReports", "Effect": "Allow",
      "Action": ["s3:GetObject", "s3:ListBucket"],
      "Resource": ["arn:aws:s3:::acme-reports", "arn:aws:s3:::acme-reports/*"] },
    { "Sid": "OnlyFromOffice", "Effect": "Deny", "Action": "*", "Resource": "*",
      "Condition": { "NotIpAddress": { "aws:SourceIp": "203.0.113.0/24" } } }
  ]
}`,
mfabad:`{
  "Version": "2012-10-17",
  "Statement": [
    { "Sid": "AdminEc2", "Effect": "Allow", "Action": "ec2:*", "Resource": "*" },
    { "Sid": "NoTerminateWithoutMfa", "Effect": "Deny",
      "Action": "ec2:TerminateInstances", "Resource": "*",
      "Condition": { "Bool": { "aws:MultiFactorAuthPresent": "false" } } }
  ]
}`,
mfagood:`{
  "Version": "2012-10-17",
  "Statement": [
    { "Sid": "AdminEc2", "Effect": "Allow", "Action": "ec2:*", "Resource": "*" },
    { "Sid": "NoTerminateWithoutMfa", "Effect": "Deny",
      "Action": "ec2:TerminateInstances", "Resource": "*",
      "Condition": { "BoolIfExists": { "aws:MultiFactorAuthPresent": "false" } } }
  ]
}`,
notaction:`{
  "Version": "2012-10-17",
  "Statement": [
    { "Sid": "EverythingButIam", "Effect": "Allow",
      "NotAction": "iam:*", "Resource": "*" }
  ]
}`};
const PLAB={admin:'Admin: * on *',reports:'Least privilege: reports',office:'Office network only',mfabad:'MFA check (Bool)',mfagood:'MFA check (BoolIfExists)',notaction:'NotAction trap'};
const GOAL={R1:'allow',R3:'allow',R8:'allow'};
function iamLab(box){box.className='panel';
  box.innerHTML=`<h3>Write an IAM policy, see what it allows</h3><p class="mini" style="margin:0 0 8px">Edit the identity policy; all eight requests are re-evaluated with AWS's rules. The goal for the reporting app: allow R1, R3 and R8, and nothing else.</p>
<div style="display:flex;gap:6px;flex-wrap:wrap;margin-bottom:6px">${Object.keys(PRE).map(k=>`<button type="button" class="toggle ip" data-k="${k}" style="min-width:0;padding:4px 10px;font-family:Inter,sans-serif;font-size:14px">${PLAB[k]}</button>`).join('')}</div>
<textarea class="mono it" rows="15" spellcheck="false" aria-label="IAM policy JSON" style="width:100%;box-sizing:border-box;font-size:13px"></textarea>
<p class="fb is" style="margin:6px 0"></p><div class="tablebox"><table class="stack"><thead><tr><th>Request</th><th>Action and resource</th><th>Context</th><th>Decision</th></tr></thead><tbody class="ir"></tbody></table></div>`;
  const ta=$('.it',box);
  const draw=()=>{let st;try{st=parsePolicy(ta.value)}catch(e){$('.is',box).className='fb is no';$('.is',box).textContent=e.message;$('.ir',box).innerHTML='';return null}
    let res;try{res=REQ.map(q=>decide(st,q))}catch(e){$('.is',box).className='fb is no';$('.is',box).textContent=e.message;$('.ir',box).innerHTML='';return null}
    const goal=REQ.every((q,i)=>(res[i].d==='allow')===(GOAL[q.id]==='allow'));
    $('.is',box).className='fb is '+(goal?'ok':'');$('.is',box).innerHTML=goal?'Goal met: the reporting app can do exactly its job and nothing more.':`Allowed: ${REQ.filter((q,i)=>res[i].d==='allow').map(q=>q.id).join(', ')||'nothing'}. Goal: R1, R3, R8 only.`;
    $('.ir',box).innerHTML=REQ.map((q,i)=>{const r=res[i],col=r.d==='allow'?'var(--tcp)':r.d==='deny'?'var(--red)':'var(--muted)',lab=r.d==='allow'?'Allowed':r.d==='deny'?'Explicit deny':'Implicit deny';
      return`<tr><td><b>${q.id}</b> <span class="mini">${esc(q.d)}; ${esc(q.who)}</span></td><td class="mono" style="font-size:12px;overflow-wrap:anywhere">${esc(q.a)}<br>${esc(q.r)}</td><td class="mono" style="font-size:12px">MFA: ${q.ctx['aws:MultiFactorAuthPresent']??'(key absent)'}<br>IP: ${q.ctx['aws:SourceIp']}</td><td><b style="color:${col}">${lab}</b>${r.by.length?`<br><span class="mini">${esc(r.by.join(', '))}</span>`:''}</td></tr>`}).join('');
    return res.map(r=>r.d[0]).join('')};
  ta.addEventListener('input',()=>{$$('.ip',box).forEach(x=>x.classList.remove('on'));draw()});
  box.addEventListener('click',e=>{const b=e.target.closest('.ip');if(!b)return;$$('.ip',box).forEach(x=>x.classList.toggle('on',x===b));ta.value=PRE[b.dataset.k];draw()});
  ta.value=PRE.admin;$('.ip',box).classList.add('on');draw();box._run=v=>{ta.value=v;return draw()}}
const iamTest=box=>{const f=[];
  const exp={admin:'aaaaaaaa',reports:'aiaiiiia',office:'aiaiiiid',mfabad:'iiiiaaii',mfagood:'iiiiadii',notaction:'aaaaaaia'};
  Object.entries(exp).forEach(([k,v])=>{const r=box._run(PRE[k]);if(r!==v)f.push(`iam: ${k} expected ${v}, got ${r}`)});
  if(box._run('{"Statement":{"Effect":"Allow","Action":"s3:Get*","Resource":"arn:aws:s3:::acme-*"}}')!=='aiiaiiia')f.push('iam: single statement object with wildcards failed');
  if(box._run('{"Statement":[{"Effect":"Permit","Action":"*","Resource":"*"}]}')!==null)f.push('iam: bad Effect should error');
  if(box._run('{"Statement":[{"Effect":"Allow","Action":"*","Resource":"*","Condition":{"DateGreaterThan":{"aws:CurrentTime":"2026-01-01"}}}]}')!==null)f.push('iam: unsupported operator should error');
  if(!inCidr('203.0.113.200','203.0.113.0/24')||inCidr('203.0.114.1','203.0.113.0/24'))f.push('iam: CIDR matching wrong');
  box._run(PRE.admin);$$('.ip',box).forEach((x,i)=>x.classList.toggle('on',i===0));return f};

/* ---------- audit lab ---------- */
const BUCKETS=['acme-reports','acme-payroll','acme-build-artifacts','acme-cloudtrail-logs'];
const PAB=`{
    "PublicAccessBlockConfiguration": {
        "BlockPublicAcls": true,
        "IgnorePublicAcls": true,
        "BlockPublicPolicy": true,
        "RestrictPublicBuckets": true
    }
}`;
const CRED=`user,arn,password_enabled,mfa_active,access_key_1_active,access_key_1_last_rotated,access_key_1_last_used_date
<root_account>,arn:aws:iam::${ACCT}:root,not_supported,false,false,N/A,N/A
admin,arn:aws:iam::${ACCT}:user/admin,true,true,false,N/A,N/A
ci-deploy,arn:aws:iam::${ACCT}:user/ci-deploy,false,false,true,2023-02-14T09:12:44+00:00,2026-12-10T02:51:09+00:00
reporting-app,arn:aws:iam::${ACCT}:user/reporting-app,false,false,true,2026-09-30T11:02:10+00:00,2026-12-10T08:00:03+00:00
m.garcia,arn:aws:iam::${ACCT}:user/m.garcia,true,true,false,N/A,N/A`;
const LCMD={
help:{o:`Read-only audit of AWS account ${ACCT}, with the SecurityAudit role.
Real AWS CLI commands; the account is fictional.

  aws sts get-caller-identity
  aws iam get-account-summary
  aws iam get-credential-report --query Content --output text | base64 -d
  aws s3api list-buckets --query "Buckets[].Name"
  aws s3api get-public-access-block --bucket NAME
  aws s3api get-bucket-policy-status --bucket NAME
  aws s3api get-bucket-policy --bucket NAME
  aws ec2 describe-security-groups --filters Name=ip-permission.cidr,Values=0.0.0.0/0
  aws ec2 describe-instances --query "Reservations[].Instances[].[InstanceId,MetadataOptions.HttpTokens]" --output text
  aws cloudtrail describe-trails
  aws cloudtrail get-trail-status --name org-trail
  aws cloudtrail lookup-events --lookup-attributes AttributeKey=EventName,AttributeValue=StopLogging`},
'aws sts get-caller-identity':{o:`{
    "UserId": "AROAEXAMPLEID:auditor",
    "Account": "${ACCT}",
    "Arn": "arn:aws:sts::${ACCT}:assumed-role/SecurityAudit/auditor"
}`},
'aws iam get-account-summary':{o:`{
    "SummaryMap": {
        "Users": 5,
        "Roles": 14,
        "Policies": 9,
        "AccountMFAEnabled": 0,
        "AccountAccessKeysPresent": 0,
        "MFADevicesInUse": 2
    }
}`,x:'AccountMFAEnabled 0 means the root user has no MFA. The root user can do anything, including closing the account.'},
'aws iam get-credential-report --query Content --output text | base64 -d':{o:CRED,x:'The credential report covers every user. Compare key ages with today, 11 December 2026.'},
'aws s3api list-buckets --query "Buckets[].Name"':{o:JSON.stringify(BUCKETS,null,4)},
'aws ec2 describe-security-groups --filters Name=ip-permission.cidr,Values=0.0.0.0/0':{o:`{
    "SecurityGroups": [
        {
            "GroupId": "sg-0c3d4e5f6a7b8c9d0",
            "GroupName": "web-public",
            "IpPermissions": [
                { "IpProtocol": "tcp", "FromPort": 443, "ToPort": 443, "IpRanges": [ { "CidrIp": "0.0.0.0/0" } ] }
            ]
        },
        {
            "GroupId": "sg-0a1b2c3d4e5f60718",
            "GroupName": "legacy-admin",
            "IpPermissions": [
                { "IpProtocol": "tcp", "FromPort": 3389, "ToPort": 3389, "IpRanges": [ { "CidrIp": "0.0.0.0/0" } ] }
            ]
        }
    ]
}`,x:'HTTPS open to the world is the point of a web server. Remote Desktop open to the world is not.'},
'aws ec2 describe-instances --query "Reservations[].Instances[].[InstanceId,MetadataOptions.HttpTokens]" --output text':{o:`i-0abc1234def567890	required
i-0f1e2d3c4b5a69788	optional
i-0123456789abcdef0	required`,x:'"optional" means the instance still answers IMDSv1 requests, which need no session token.'},
'aws cloudtrail describe-trails':{o:`{
    "trailList": [
        {
            "Name": "org-trail",
            "S3BucketName": "acme-cloudtrail-logs",
            "IsMultiRegionTrail": true,
            "LogFileValidationEnabled": true,
            "HomeRegion": "us-east-1"
        }
    ]
}`},
'aws cloudtrail get-trail-status --name org-trail':{o:`{
    "IsLogging": false,
    "LatestDeliveryTime": "2026-12-10T02:50:12+00:00",
    "StopLoggingTime": "2026-12-10T02:51:09+00:00"
}`,x:'Someone stopped the trail. Event history still keeps 90 days of management events, including that call.'},
'aws cloudtrail lookup-events --lookup-attributes AttributeKey=EventName,AttributeValue=StopLogging':{o:`{
    "Events": [
        {
            "EventName": "StopLogging",
            "EventTime": "2026-12-10T02:51:09+00:00",
            "Username": "ci-deploy",
            "CloudTrailEvent": "{\\"eventSource\\":\\"cloudtrail.amazonaws.com\\",\\"sourceIPAddress\\":\\"198.51.100.77\\",\\"userAgent\\":\\"aws-cli/2.17.1\\",\\"requestParameters\\":{\\"name\\":\\"org-trail\\"}}"
        }
    ]
}`,x:'The old ci-deploy key, used from an address outside the company, turned off logging. That is no longer an audit finding; it is an incident (module 17).'}};
const POL={'acme-build-artifacts':`{
    "Policy": "{\\"Version\\":\\"2012-10-17\\",\\"Statement\\":[{\\"Sid\\":\\"PublicRead\\",\\"Effect\\":\\"Allow\\",\\"Principal\\":\\"*\\",\\"Action\\":\\"s3:GetObject\\",\\"Resource\\":\\"arn:aws:s3:::acme-build-artifacts/*\\"}]}"
}`};
const lfb=c=>{let m=/^aws s3api (get-public-access-block|get-bucket-policy-status|get-bucket-policy) --bucket (\S+)$/.exec(c);
  if(m){const [,op,b]=m;if(!BUCKETS.includes(b))return{e:`An error occurred (NoSuchBucket) when calling the ${op==='get-public-access-block'?'GetPublicAccessBlock':op==='get-bucket-policy-status'?'GetBucketPolicyStatus':'GetBucketPolicy'} operation: The specified bucket does not exist`};
    const pub=b==='acme-build-artifacts';
    if(op==='get-public-access-block')return pub?{o:'An error occurred (NoSuchPublicAccessBlockConfiguration) when calling the GetPublicAccessBlock operation: The public access block configuration was not found',x:'No Block Public Access on this bucket. Since April 2023 new buckets get it by default, so someone turned it off, or the bucket is older.'}:{o:PAB};
    if(op==='get-bucket-policy-status')return{o:`{\n    "PolicyStatus": {\n        "IsPublic": ${pub}\n    }\n}`,x:pub?'IsPublic true: the bucket policy grants access to everyone.':undefined};
    return POL[b]?{o:POL[b],x:'Principal "*" with s3:GetObject: anyone on the internet can download every object.'}:{o:'An error occurred (NoSuchBucketPolicy) when calling the GetBucketPolicy operation: The bucket policy does not exist'}}
  if(/^aws cloudtrail get-trail-status --name (\S+)$/.test(c))return{e:'An error occurred (TrailNotFoundException) when calling the GetTrailStatus operation: Unknown trail'};
  if(/^aws\b/.test(c))return{e:'This lab knows the commands listed in help. Copy one and change only the bucket name.'};return null};

CFM.register({id:21,title:'Cloud security',
intro:`<p class="lead">In the cloud, the provider secures the buildings, hardware and hypervisors. You still own your data, your identities and every setting, and that is where cloud breaches almost always begin.</p><p>You will see where the line falls for each service model, write IAM policies against AWS's real evaluation rules, and audit an account that has every classic mistake, plus one that turns into an incident.</p>`,
hero:{t:'custom',render:hero,test:heroTest},
sections:[
{id:'basics',title:'What goes wrong in the cloud',nav:'Basics',cols:true,blocks:[
{t:'html',h:`<p>The provider's side rarely fails. The customer's side fails often, and in a few repeating ways:</p><ul><li><b>Identity</b>: leaked access keys, no MFA, roles that can do far more than their job.</li><li><b>Exposure</b>: storage buckets, databases or admin ports reachable from the whole internet.</li><li><b>Blind spots</b>: logging that was never switched on, is kept for too short a time, or that an attacker can turn off.</li><li><b>Pipelines</b>: build systems holding powerful credentials, and infrastructure code that copies one mistake everywhere.</li></ul>`},
{t:'html',h:`<h3>NSA and CISA's top ten cloud mitigations</h3><ol style="padding-left:20px;margin-top:0"><li>Uphold the shared responsibility model</li><li>Secure identity and access management</li><li>Secure key management</li><li>Network segmentation and encryption</li><li>Secure data in the cloud</li><li>Defend CI/CD environments</li><li>Secure deployments through infrastructure as code</li><li>Account for hybrid and multi-cloud complexity</li><li>Mitigate risks from managed service providers</li><li>Manage cloud logs for threat hunting</li></ol><p class="mini">From <a href="${TOP10}">Top Ten Cloud Security Mitigation Strategies</a>, NSA with CISA, March 2024.</p>`}]},
{id:'iam',title:'IAM: identity is the perimeter',nav:'IAM',blocks:[
{t:'html',h:`<p>Every AWS API call is checked against policies. The core rules, from <a href="${EVAL}">AWS's policy evaluation logic</a>, are short:</p><ol><li>Everything starts denied (an <b>implicit deny</b>).</li><li>An <b>Allow</b> in an identity policy or a resource policy can grant access.</li><li>An <b>explicit Deny</b> anywhere beats every Allow.</li></ol><p>Organisation guardrails (SCPs and RCPs) and permissions boundaries can only narrow this further: an action must be allowed by every layer that applies.</p>`},
{t:'custom',render:iamLab,test:iamTest},
{t:'html',h:`<h3>Three lessons hidden in the presets</h3><ul><li><b>MFA check (Bool)</b> lets R6 through. Requests signed with a long-term access key carry no <span class="mono">aws:MultiFactorAuthPresent</span> key at all, so <span class="mono">Bool ... "false"</span> never matches. AWS's <a href="${CKEYS}">condition key documentation</a> says to use <span class="mono">BoolIfExists</span> in deny statements for exactly this reason.</li><li><b>NotAction trap</b>: "everything except IAM" still allows reading payroll and terminating servers. NotAction with Allow is almost always broader than intended.</li><li><b>Office network only</b>: an explicit Deny with a condition is how you add guardrails without touching every Allow.</li></ul>`}]},
{id:'exposure',title:'Storage, metadata and credentials',nav:'Exposure',cols:true,blocks:[
{t:'html',h:`<h3>Public storage</h3><p>A bucket policy with <span class="mono">"Principal": "*"</span> makes data public. Since April 2023, AWS <a href="${S3DEF}">turns on S3 Block Public Access and disables ACLs for every new bucket</a>, so a public bucket today means someone deliberately turned protection off, or the bucket is older. Turn Block Public Access on at the account level too, and treat any exception as a reviewed decision.</p>
<h3>Long-lived keys</h3><p>Access keys never expire on their own. Prefer roles with short-lived credentials, federation for people, and workload identity federation for CI/CD systems, so there is nothing permanent to leak. Where keys must exist, rotate them and alert on use from unexpected places.</p>`},
{t:'html',h:`<h3>The instance metadata service</h3><p>Every cloud VM can ask a local metadata endpoint for information, including temporary credentials for its role. If a web application can be tricked into fetching URLs for an attacker (server-side request forgery, module 11), it may hand those credentials over. <b>IMDSv2</b> requires a session token obtained with a PUT request first, which typical SSRF bugs cannot send, and a hop limit stops containers from reaching it by default.</p><p>AWS lets you <a href="${IMDS}">require IMDSv2 as the account default</a> per Region, so new instances launch with HttpTokens set to required. Existing instances keep their setting until you change them.</p>
<pre><code>aws ec2 modify-instance-metadata-defaults --region us-east-1 \\
    --http-tokens required --http-put-response-hop-limit 2</code></pre>`}]},
{id:'logs',title:'Cloud audit logs',nav:'Logs',blocks:[
{t:'html',h:`<p>Cloud control planes log who changed what. Know what is on by default, and for how long:</p><div class="tablebox"><table class="stack"><thead><tr><th>Provider</th><th>Log</th><th>By default</th></tr></thead><tbody>
<tr><td>AWS</td><td>CloudTrail <a href="${CT}">event history</a></td><td>On for every account: 90 days of management events per Region. Data events (such as S3 object reads) need a trail or event data store.</td></tr>
<tr><td>Azure</td><td><a href="${AZ}">Activity log</a></td><td>Collected automatically for control-plane changes and kept 90 days. Resource logs (data-plane operations) need a diagnostic setting.</td></tr>
<tr><td>Google Cloud</td><td><a href="${GCP}">Cloud Audit Logs</a></td><td>Admin Activity and System Event logs are always written and cannot be disabled. Data Access logs are off by default except for BigQuery.</td></tr></tbody></table></div>
<p>Send logs to a separate, locked-down account or project with longer retention, and alert on changes to logging itself: stopping a trail or deleting a diagnostic setting is a classic attacker step (ATT&amp;CK <a href="${ATT('T1685/002')}">T1685.002</a>, Disable or Modify Cloud Log).</p>`}]},
{id:'lab',title:'Lab: audit account 111122223333',nav:'Lab',blocks:[
{t:'terminal',prompt:'auditor@cloudshell:~$',start:'help',cmds:LCMD,fallback:lfb,intro:'<p>You have read-only access. Work through identities, storage, network, instances and logging.</p>',
chips:['aws iam get-account-summary','aws iam get-credential-report --query Content --output text | base64 -d','aws s3api list-buckets --query "Buckets[].Name"','aws s3api get-public-access-block --bucket acme-build-artifacts','aws s3api get-bucket-policy-status --bucket acme-build-artifacts','aws s3api get-bucket-policy --bucket acme-build-artifacts','aws ec2 describe-security-groups --filters Name=ip-permission.cidr,Values=0.0.0.0/0','aws ec2 describe-instances --query "Reservations[].Instances[].[InstanceId,MetadataOptions.HttpTokens]" --output text','aws cloudtrail get-trail-status --name org-trail','aws cloudtrail lookup-events --lookup-attributes AttributeKey=EventName,AttributeValue=StopLogging'],
testCmds:['aws sts get-caller-identity','aws cloudtrail describe-trails','aws s3api get-public-access-block --bucket acme-reports','aws s3api get-bucket-policy --bucket acme-payroll','aws s3api get-bucket-policy --bucket nope','aws iam list-users'],expectErr:['aws s3api get-bucket-policy --bucket nope','aws iam list-users']},
{t:'check',title:'Audit findings',intro:'Everything you need is in the terminal above.',qs:[
{q:'Does the root user have MFA? (yes or no)',ph:'yes / no',mode:'ci',ans:['no'],ok:'Correct: AccountMFAEnabled is 0. Add MFA to root first and lock its credentials away.',hint:'aws iam get-account-summary'},
{q:'Which user has an access key that has not been rotated for almost four years?',ph:'user name',mode:'ci',ans:['ci-deploy'],ok:'Correct: last rotated February 2023. A CI system should use short-lived federated credentials instead.',hint:'The credential report.'},
{q:'Which bucket is public?',ph:'bucket',mode:'ci',ans:['acme-build-artifacts'],ok:'Correct: no Block Public Access, and a policy allowing anyone to read every object.',hint:'Check get-bucket-policy-status for each bucket.'},
{q:'Which port is open to the whole internet when it should not be?',ph:'port',mode:'ci',ans:['3389'],ok:'Correct: Remote Desktop. Use a bastion, VPN or the provider\'s session manager instead.',hint:'The legacy-admin security group.'},
{q:'Which instance still allows IMDSv1?',ph:'instance ID',mode:'ci',ans:['i-0f1e2d3c4b5a69788'],ok:'Correct: HttpTokens is optional. Set it to required.',hint:'describe-instances.'},
{q:'Which user stopped CloudTrail logging, and from which IP address? (user, IP)',ph:'user, IP',mode:'set',ans:['ci-deploy,198.51.100.77'],ok:'Correct. A forgotten key, used from outside, turned off the logs: disable the key, restart logging, and start incident response.',hint:'lookup-events for StopLogging.'}]}]},
{id:'tools',title:'Tools in depth',nav:'Tools',blocks:[{t:'tools',items:[
{n:'Prowler',w:'An open-source tool that checks cloud accounts against security best practices and compliance frameworks.',h:'It calls the provider\'s read-only APIs and runs hundreds of checks across AWS, Azure, Google Cloud, Kubernetes, Microsoft 365 and more.',c:['prowler aws','prowler aws --list-compliance','prowler dashboard'],r:'Each finding has a status, severity, resource and remediation; the dashboard groups them by service and framework.',sec:'Find this lab\'s problems across real accounts in minutes.',src:[[PROW,'Prowler on GitHub']]},
{n:'IAM Access Analyzer',w:'AWS\'s built-in analysis of who can reach your resources.',h:'External access findings show resources shared outside your account or organisation; unused access findings show roles, keys and passwords nobody uses.',c:['aws accessanalyzer list-analyzers','aws accessanalyzer list-findings-v2 --analyzer-arn ARN'],r:'Each finding names the resource, the outside principal or the unused permission.',sec:'Catch public buckets and forgotten keys continuously, not once a year.',src:[[AA,'AWS docs: IAM Access Analyzer']]},
{n:'Checkov',w:'An open-source scanner for infrastructure-as-code.',h:'It reads Terraform, CloudFormation, Kubernetes, Helm, Bicep and more, and flags misconfigurations before they are deployed.',c:['checkov -d .','checkov -f main.tf','checkov --check CKV_AWS_20,CKV_AWS_57 -d .'],r:'Each failed check has an ID, the file and line, and a guideline link.',sec:'Stop the public bucket in code review instead of finding it in production.',src:[[CHECKOV,'Checkov on GitHub']]},
{n:'Trivy',w:'An open-source scanner for container images, file systems, repositories and Kubernetes.',h:'It finds known vulnerabilities, misconfigurations, secrets and licences in one pass.',c:['trivy image python:3.12-slim','trivy fs --scanners vuln,secret,misconfig .'],r:'Results are grouped by target and severity, with the fixed version where one exists.',sec:'Scan images and infrastructure code in CI. A lesson from March 2026: attackers compromised a Trivy release and its GitHub Action tags (CVE-2026-33634), so pin actions to commit SHAs and verify signatures, even for security tools.',src:[[TRIVY,'Trivy on GitHub'],[TRIVYADV,'Trivy advisory GHSA-69fq-xp46-6x23']]}
]}]},
{id:'quiz',title:'Check yourself',nav:'Quiz',blocks:[{t:'quiz',qs:[
{q:'In SaaS, who is responsible for user accounts and their access?',o:['The provider','You','Nobody','The network team'],a:1,e:'Data, configuration and identities stay yours in every model.',s:SR},
{q:'An identity policy allows s3:*; a resource policy explicitly denies s3:DeleteObject. Can the user delete objects?',o:['Yes','No: an explicit deny wins','Only with MFA','Only from the console'],a:1,e:'Explicit deny overrides every allow.',s:EVAL},
{q:'Why can Bool with aws:MultiFactorAuthPresent = "false" fail to block access-key requests?',o:['Keys always have MFA','The key is absent for long-term credentials, so the condition does not match','Bool is deprecated','Deny never applies to keys'],a:1,e:'Use BoolIfExists in deny statements.',s:CKEYS},
{q:'What does IMDSv2 add?',o:['Encryption of the disk','A session token obtained with a PUT request before metadata can be read','A firewall','Faster boot'],a:1,e:'Typical SSRF bugs cannot send the PUT with the right header.',s:IMDS},
{q:'Without any configuration, how long does AWS keep management events in CloudTrail event history?',o:['7 days','30 days','90 days','Forever'],a:2,e:'Create a trail to keep them longer and to capture data events.',s:CT},
{q:'Which Google Cloud audit logs are off by default for most services?',o:['Admin Activity','System Event','Data Access','Policy Denied'],a:2,e:'Data Access logs can be large; BigQuery is the exception.',s:GCP}
]}]},
{id:'sources',title:'Sources for this module',nav:'Sources',blocks:[{t:'sources',list:[
[SR,'Microsoft Learn','Shared responsibility in the cloud'],[TOP10,'NSA and CISA','Top Ten Cloud Security Mitigation Strategies (March 2024)'],[EVAL,'AWS','Policy evaluation logic'],[CKEYS,'AWS','Global condition context keys'],[S3DEF,'AWS','S3 Block Public Access and ACLs disabled by default for new buckets (April 2023)'],[IMDS,'AWS','Configure the instance metadata options for new instances'],[CT,'AWS','CloudTrail event history'],[AZ,'Microsoft Learn','Activity log in Azure Monitor'],[GCP,'Google Cloud','Cloud Audit Logs overview'],[AA,'AWS','IAM Access Analyzer'],[PROW,'Prowler','prowler-cloud/prowler'],[CHECKOV,'Prisma Cloud','Checkov'],[TRIVY,'Aqua Security','Trivy'],[TRIVYADV,'Aqua Security','GHSA-69fq-xp46-6x23 (CVE-2026-33634)'],[ATT('T1685/002'),'MITRE ATT&CK T1685.002','Disable or Modify Cloud Log']
]}]}
]});
}
