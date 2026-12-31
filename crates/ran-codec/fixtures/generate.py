"""Independently create APER fixture with asn1tools; requires pinned asn1tools release."""
from pathlib import Path
import asn1tools

here = Path(__file__).parent
schema = asn1tools.compile_files(str(here / "setup.asn"), codec="per")
encode = schema.encode
plmn = bytes.fromhex("00f110")
slices = [{"slice":{"sst":b"\x01"}}]
broadcasts=[{"plmn":plmn,"slices":slices}]
def ie(i, c, typ, value):
    return dict(id=i,criticality=c,value=encode(typ,value))
def pdu(kind, procedure, ies):
    return encode("Pdu",(kind,dict(procedure=procedure,criticality="reject",value=encode("Body",dict(ies=ies)))))
req = [
    ie(27,"reject","GlobalRan",("gnb",{"plmn":plmn,"gnbId":("id",(bytes.fromhex("000004"),22))})),
    ie(102,"reject","SupportedTAs",[{"tac":b"\x00\x00\x01","broadcasts":broadcasts}]),
    ie(21,"ignore","Paging","v128"),
]
resp = [
    ie(1,"reject","Name","iCell-AMF"),
    ie(96,"reject","Guamis",[{"guami":{"plmn":plmn,"region":(b"\x01",8),"set":(b"\x00\x40",10),"pointer":(b"\x04",6)}}]),
    ie(86,"ignore","Capacity",255),
    ie(80,"reject","PlmnSupport",broadcasts),
]
for name, value in [
    ("ng-request.hex",pdu("initiating",21,req)),
    ("ng-response.hex",pdu("successful",21,resp)),
]:
    (here / name).write_text(value.hex()+"\n")
for i in resp:
    (here / f"ng-ie-{i['id']}.hex").write_text(i["value"].hex()+"\n")

# Second synthetic profile reserved for the isolated gNB peer test, MCC 999 MNC 70.
plmn=bytes.fromhex("99f907")
broadcasts=[{"plmn":plmn,"slices":slices}]
lab_req=[
    ie(27,"reject","GlobalRan",("gnb",{"plmn":plmn,"gnbId":("id",(bytes.fromhex("00000001"),32))})),
    ie(102,"reject","SupportedTAs",[{"tac":b"\x00\x00\x01","broadcasts":broadcasts}]),
    ie(21,"ignore","Paging","v128"),
]
lab_resp=[
    ie(1,"reject","Name","iCell-AMF"),
    ie(96,"reject","Guamis",[{"guami":{"plmn":plmn,"region":(b"\x01",8),"set":(b"\x00\x40",10),"pointer":(b"\x04",6)}}]),
    ie(86,"ignore","Capacity",255),
    ie(80,"reject","PlmnSupport",broadcasts),
]
(here/"lab-ng-request.hex").write_text(pdu("initiating",21,lab_req).hex()+"\n")
(here/"lab-ng-response.hex").write_text(pdu("successful",21,lab_resp).hex()+"\n")
for i in lab_resp:
    (here / f"lab-ng-ie-{i['id']}.hex").write_text(i["value"].hex()+"\n")

s1_req=[
    ie(59,"reject","GlobalEnb",{"plmn":plmn,"enb":("macro",(bytes.fromhex("000010"),20))}),
    ie(64,"reject","LteTas",[{"tac":b"\x00\x01","broadcasts":[plmn]}]),
    ie(137,"ignore","Paging","v128"),
]
s1_resp=[
    ie(105,"reject","Gummeis",[{"plmns":[plmn],"groups":[b"\x00\x01"],"codes":[b"\x01"]}]),
    ie(87,"ignore","Capacity",255),
]
(here/"s1-request.hex").write_text(pdu("initiating",17,s1_req).hex()+"\n")
(here/"s1-response.hex").write_text(pdu("successful",17,s1_resp).hex()+"\n")
for i in s1_resp:
    (here / f"s1-ie-{i['id']}.hex").write_text(i["value"].hex()+"\n")

nas=bytes.fromhex("7e004179000d0199f907000000000001")
nr_loc=("nr",{
    "cgi":{"plmn":plmn,"cell":(bytes.fromhex("0000000100"),36)},
    "tai":{"plmn":plmn,"tac":b"\x00\x00\x01"},
})
nr_time=("nr",{"cgi":nr_loc[1]["cgi"],"tai":nr_loc[1]["tai"],"timestamp":b"\x12\x34\x56\x78"})
amf_id=0x0102030405
ran_id=0x01020304
def nas_pdu(procedure, ies):
    return encode("Pdu",("initiating",dict(procedure=procedure,criticality="ignore",value=encode("Body",dict(ies=ies)))))
initial=[
    ie(85,"reject","RanUeId",ran_id),
    ie(38,"reject","NasPdu",nas),
    ie(121,"reject","UserLocation",nr_loc),
    ie(90,"ignore","RrcCause","moSignalling"),
    ie(112,"ignore","UeContextReq","requested"),
]
uplink=[
    ie(10,"reject","AmfUeId",amf_id),
    ie(85,"reject","RanUeId",ran_id),
    ie(38,"reject","NasPdu",nas),
    ie(121,"ignore","UserLocation",nr_time),
]
downlink=[
    ie(10,"reject","AmfUeId",amf_id),
    ie(85,"reject","RanUeId",ran_id),
    ie(38,"reject","NasPdu",bytes.fromhex("7e0056")),
]
for name,p,ies in [("initial-ue",15,initial),("uplink-nas",46,uplink),("downlink-nas",4,downlink)]:
    (here/(name+".hex")).write_text(nas_pdu(p,ies).hex()+"\n")
    for i in ies: (here/(name+"-ie-"+str(i["id"])+".hex")).write_text(i["value"].hex()+"\n")

# Dynamic NG Setup Response cross-check: three-digit MNC, non-trivial fields.
dynamic_plmn=bytes.fromhex("130062")  # MCC 310, MNC 260
dynamic_slices=[{"slice":{"sst":b"\xa5"}}]
dynamic_resp=[
    ie(1,"reject","Name","AMF(310-260): Lab"),
    ie(96,"reject","Guamis",[{"guami":{"plmn":dynamic_plmn,"region":(b"\xa5",8),"set":(bytes.fromhex("aac0"),10),"pointer":(b"\xac",6)}}]),
    ie(86,"ignore","Capacity",128),
    ie(80,"reject","PlmnSupport",[{"plmn":dynamic_plmn,"slices":dynamic_slices}]),
]
(here/"dynamic-ng-response.hex").write_text(pdu("successful",21,dynamic_resp).hex()+"\n")
for i in dynamic_resp:
    (here / f"dynamic-ng-ie-{i['id']}.hex").write_text(i["value"].hex()+"\n")
