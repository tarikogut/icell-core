"""Independent APER root fixture for TS 36.413 Release 10."""
from pathlib import Path
import asn1tools
p=Path(__file__).parent
e=asn1tools.compile_files(str(p/"s1context.asn"),codec="per").encode
def ie(i,c,t,v):return dict(id=i,criticality=c,value=e(t,v))
def pdu(k,ies):return e("Pdu",(k,dict(procedure=9,criticality="reject",value=e("Body",dict(ies=ies)))))
def save(n,d):(p/(n+".hex")).write_text(d.hex()+"\n")
mme=0x01020304;enb=0x010203
req_item=ie(52,"reject","SetupItem",{"ebi":5,"qos":{"qci":9,"arp":{"priority":8,"capability":"no","vulnerability":"no"}},"address":(bytes([127,0,0,1]),32),"teid":bytes.fromhex("10203040"),"nas":bytes.fromhex("0742")})
res_item=ie(50,"ignore","ResponseItem",{"ebi":5,"address":(bytes([127,0,0,2]),32),"teid":bytes.fromhex("50607080")})
req=[ie(0,"reject","MmeId",mme),ie(8,"reject","EnbId",enb),ie(66,"reject","Ambr",{"down":100000000,"up":50000000}),ie(24,"reject","ErabList",[req_item]),ie(107,"reject","Capabilities",{"enc":(bytes.fromhex("6000"),16),"integrity":(bytes.fromhex("2000"),16)}),ie(73,"reject","Key",(bytes(range(32)),256))]
res=[ie(0,"ignore","MmeId",mme),ie(8,"ignore","EnbId",enb),ie(51,"ignore","ErabList",[res_item])]
save("s1context-request",pdu("initiating",req))
save("s1context-response",pdu("successful",res))
for item in req+res:
    save("s1context-ie-"+str(item["id"]),item["value"])
save("s1context-request-item",req_item["value"])
save("s1context-response-item",res_item["value"])
