"""Generate the requirement-comparison benchmark with ground truth fixed BY CONSTRUCTION (before any tool is run)."""
import json,os,shutil
HERE=os.path.dirname(os.path.abspath(__file__)); os.chdir(HERE); OUT='bench'; shutil.rmtree(OUT,ignore_errors=True)
for d in ('policies','requirements'): os.makedirs(f'{OUT}/{d}')
# AWS: (id, description, required actions, required resource, extra unrelated action, other resource)
AWS=[
('aws-s3-reader','read objects from one bucket',['s3:GetObject'],'arn:aws:s3:::app-data/*','s3:DeleteObject','arn:aws:s3:::other-data/*','s3'),
('aws-s3-writer','upload objects to one bucket',['s3:PutObject'],'arn:aws:s3:::uploads/*','s3:DeleteBucket','arn:aws:s3:::backups/*','s3'),
('aws-ddb-reader','read items from one table',['dynamodb:GetItem','dynamodb:Query'],'arn:aws:dynamodb:us-east-1:111122223333:table/orders','dynamodb:DeleteTable','arn:aws:dynamodb:us-east-1:111122223333:table/users','dynamodb'),
('aws-ddb-writer','write items to one table',['dynamodb:PutItem','dynamodb:UpdateItem'],'arn:aws:dynamodb:us-east-1:111122223333:table/events','dynamodb:BatchWriteItem','arn:aws:dynamodb:us-east-1:111122223333:table/audit','dynamodb'),
('aws-sqs-consumer','receive messages from one queue',['sqs:ReceiveMessage','sqs:DeleteMessage'],'arn:aws:sqs:us-east-1:111122223333:jobs','sqs:PurgeQueue','arn:aws:sqs:us-east-1:111122223333:billing','sqs'),
('aws-sns-publisher','publish to one topic',['sns:Publish'],'arn:aws:sns:us-east-1:111122223333:alerts','sns:DeleteTopic','arn:aws:sns:us-east-1:111122223333:ops','sns'),
('aws-lambda-invoker','invoke one function',['lambda:InvokeFunction'],'arn:aws:lambda:us-east-1:111122223333:function:resize','lambda:UpdateFunctionCode','arn:aws:lambda:us-east-1:111122223333:function:payments','lambda'),
('aws-secrets-reader','read one secret',['secretsmanager:GetSecretValue'],'arn:aws:secretsmanager:us-east-1:111122223333:secret:db-pass-AbCdEf','secretsmanager:DeleteSecret','arn:aws:secretsmanager:us-east-1:111122223333:secret:api-key-GhIjKl','secretsmanager'),
('aws-kms-user','encrypt and decrypt with one key',['kms:Encrypt','kms:Decrypt'],'arn:aws:kms:us-east-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab','kms:ScheduleKeyDeletion','arn:aws:kms:us-east-1:111122223333:key/abcd1234-ab12-cd34-ef56-0987654321ba','kms'),
('aws-logs-writer','write to one log group',['logs:CreateLogStream','logs:PutLogEvents'],'arn:aws:logs:us-east-1:111122223333:log-group:/app/web:*','logs:DeleteLogGroup','arn:aws:logs:us-east-1:111122223333:log-group:/app/db:*','logs'),
('aws-ecr-puller','pull images from one repository',['ecr:BatchGetImage','ecr:GetDownloadUrlForLayer'],'arn:aws:ecr:us-east-1:111122223333:repository/web','ecr:DeleteRepository','arn:aws:ecr:us-east-1:111122223333:repository/db','ecr'),
('aws-ssm-reader','read one parameter',['ssm:GetParameter'],'arn:aws:ssm:us-east-1:111122223333:parameter/app/config','ssm:DeleteParameter','arn:aws:ssm:us-east-1:111122223333:parameter/app/secret','ssm'),
]
def pol(stmts): return {'Version':'2012-10-17','Statement':stmts}
truth={}
def put(name,doc,wl,variant,excess,cloud):
    path=f'{OUT}/policies/{wl}__{variant}.json'; json.dump(doc,open(path,'w'),indent=1)
    truth[f'{wl}__{variant}']={'workload':wl,'variant':variant,'cloud':cloud,'excess_items':[x.lower() for x in excess]}
for wl,desc,acts,res,extra,other,svc in AWS:
    json.dump({'workload_id':wl,'provider':'aws','description':desc,'required_actions':acts,'required_resources':[res]},open(f'{OUT}/requirements/{wl}.json','w'),indent=1)
    S=lambda a,r:{'Effect':'Allow','Action':a,'Resource':r}
    put(wl,pol([S(acts,res)]),wl,'v0_exact',[],'aws')
    put(wl,pol([S(acts+[extra],res)]),wl,'v1_extra_action',[extra],'aws')
    put(wl,pol([S([f'{svc}:*'],res)]),wl,'v2_service_wildcard',[f'{svc}:*'],'aws')
    put(wl,pol([S(acts,'*')]),wl,'v3_wide_resource',['*'],'aws')
    put(wl,pol([S(acts,[res,other])]),wl,'v4_extra_resource',[other],'aws')
    put(wl,pol([S(acts[:1],res)]+([S(acts[1:],res)] if len(acts)>1 else [])),wl,'v5_split_statements',[],'aws')
# Azure role definitions (actions only)
AZ=[('az-storage-reader','read blobs',['Microsoft.Storage/storageAccounts/blobServices/containers/read','Microsoft.Storage/storageAccounts/blobServices/containers/blobs/read'],'Microsoft.Storage/storageAccounts/delete','Microsoft.Storage/*'),
('az-vm-restart','restart virtual machines',['Microsoft.Compute/virtualMachines/restart/action'],'Microsoft.Compute/virtualMachines/delete','Microsoft.Compute/*'),
('az-keyvault-secrets','read secrets',['Microsoft.KeyVault/vaults/secrets/read'],'Microsoft.KeyVault/vaults/delete','Microsoft.KeyVault/*'),
('az-sql-reader','read SQL databases',['Microsoft.Sql/servers/databases/read'],'Microsoft.Sql/servers/delete','Microsoft.Sql/*')]
for wl,desc,acts,extra,wild in AZ:
    json.dump({'workload_id':wl,'provider':'azure','description':desc,'required_actions':acts,'required_resources':[]},open(f'{OUT}/requirements/{wl}.json','w'),indent=1)
    R=lambda a:{'Name':wl,'IsCustom':True,'Description':desc,'Actions':a,'NotActions':[],'DataActions':[],'NotDataActions':[],'AssignableScopes':['/subscriptions/00000000-0000-0000-0000-000000000000']}
    put(wl,R(acts),wl,'v0_exact',[],'azure'); put(wl,R(acts+[extra]),wl,'v1_extra_action',[extra],'azure')
    put(wl,R([wild]),wl,'v2_service_wildcard',[wild],'azure'); put(wl,R(list(reversed(acts))),wl,'v5_reordered',[],'azure')
GC=[('gcp-bucket-reader','read objects',['storage.objects.get','storage.objects.list'],'storage.buckets.delete','storage.*'),
('gcp-pubsub-subscriber','receive messages',['pubsub.subscriptions.consume'],'pubsub.topics.delete','pubsub.*'),
('gcp-bq-reader','query datasets',['bigquery.jobs.create','bigquery.tables.getData'],'bigquery.datasets.delete','bigquery.*'),
('gcp-secret-reader','read one secret',['secretmanager.versions.access'],'secretmanager.secrets.delete','secretmanager.*')]
for wl,desc,acts,extra,wild in GC:
    json.dump({'workload_id':wl,'provider':'gcp','description':desc,'required_actions':acts,'required_resources':[]},open(f'{OUT}/requirements/{wl}.json','w'),indent=1)
    R=lambda a:{'name':f'projects/p/roles/{wl.replace("-","_")}','title':wl,'description':desc,'stage':'GA','includedPermissions':a}
    put(wl,R(acts),wl,'v0_exact',[],'gcp'); put(wl,R(acts+[extra]),wl,'v1_extra_action',[extra],'gcp')
    put(wl,R([wild]),wl,'v2_service_wildcard',[wild],'gcp'); put(wl,R(list(reversed(acts))),wl,'v5_reordered',[],'gcp')
json.dump(truth,open(f'{OUT}/truth.json','w'),indent=1)
print(len(truth),sum(bool(v['excess_items']) for v in truth.values()))
