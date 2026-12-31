"""Independent APER root subset fixtures from TS 38.413 Release 15."""
from pathlib import Path
import asn1tools
p=Path(__file__).parent
e=asn1tools.compile_files(str(p/"context.asn"),codec="per").encode
def ie(i,c,t,v): return dict(id=i,criticality=c,value=e(t,v))
def body(ies): return e("Body",dict(ies=ies))
def pdu(k,proc,ies):return e("Pdu",(k,dict(procedure=proc,criticality="reject",value=body(ies))))
def save(name,data):(p/(name+".hex")).write_text(data.hex()+"\n")
amf=0x0102030405;ran=0x01020304;plmn=bytes.fromhex("99f907");nas=bytes.fromhex("7e0042")
guami={"plmn":plmn,"region":(b"\x01",8),"set":(bytes.fromhex("0040"),10),"pointer":(bytes.fromhex("04"),6)}
slice={"sst":b"\x01","sd":bytes.fromhex("010203")}
caps={k:(bytes.fromhex(v),16) for k,v in [("nrEnc","6000"),("nrInt","2000"),("euEnc","0000"),("euInt","0000")]}
key=(bytes(range(32)),256)
ambr={"down":100000000,"up":50000000}
req=[ie(10,"reject","AmfUeId",amf),ie(85,"reject","RanUeId",ran),ie(110,"reject","Ambr",ambr),ie(28,"reject","Guami",guami),ie(0,"ignore","Allowed",[{"slice":slice}]),ie(119,"reject","Caps",caps),ie(94,"reject","Key",key),ie(38,"ignore","NasPdu",nas)]
resp=[ie(10,"ignore","AmfUeId",amf),ie(85,"ignore","RanUeId",ran)]
save("context-request",pdu("initiating",14,req))
save("context-response",pdu("successful",14,resp))
for item in req:save("context-ie-"+str(item["id"]),item["value"])
print("no SD",e("Allowed",[{"slice":{"sst":b"\x01"}}]).hex())
transport=("gtp",{"address":(bytes([127,0,0,1]),32),"teid":bytes.fromhex("10203040")})
qos=[{"qfi":9,"params":{"characteristics":("nonDynamic",{"fiveQI":9}),"arp":{"priority":8,"cap":"no","vuln":"no"}}}]
tr=[ie(130,"reject","Ambr",ambr),ie(139,"reject","UpTransport",transport),ie(134,"reject","PduType","ipv4"),ie(136,"reject","QosRequests",qos)]
transfer=body(tr)
setup=[ie(10,"reject","AmfUeId",amf),ie(85,"reject","RanUeId",ran),ie(74,"reject","SessionListReq",[{"psi":1,"nas":nas,"slice":slice,"transfer":transfer}])]
save("session-request",pdu("initiating",29,setup))
save("session-item-request",setup[-1]["value"])
for item in tr:save("session-transfer-ie-"+str(item["id"]),item["value"])
dl=("gtp",{"address":(bytes([127,0,0,2]),32),"teid":bytes.fromhex("50607080")})
rt=e("ResponseTransfer",{"down":{"transport":dl,"associated":[{"qfi":9}]}})
res=[ie(10,"ignore","AmfUeId",amf),ie(85,"ignore","RanUeId",ran),ie(75,"ignore","SessionListRes",[{"psi":1,"transfer":rt}])]
save("session-response",pdu("successful",29,res))
save("session-item-response",res[-1]["value"])
save("session-transfer-response",rt)
