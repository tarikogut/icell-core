"""Independent TS36.413 root ASN.1 fixture via asn1tools==0.167.0 aligned PER."""
from pathlib import Path
import asn1tools
here=Path(__file__).parent
codec=asn1tools.compile_files(str(here/"root.asn"),"per")
def ie(i,c,t,v):return dict(id=i,criticality=c,value=codec.encode(t,v))
def pdu(name,kind,proc,criticality,ies):
    data=codec.encode("Pdu",(kind,{"procedure":proc,"criticality":criticality,"value":codec.encode("Body",{"ies":ies})}))
    (here/(name+".hex")).write_text(data.hex()+"\n")
    for field in ies:
        (here/(name+"-ie-"+str(field["id"])+".hex")).write_text(field["value"].hex()+"\n")
def bits(n,width):
    return ((n<<(8*((width+7)//8)-width)).to_bytes((width+7)//8,"big"),width)
plmn=bytes.fromhex("00f110")
tac=bytes.fromhex("1abc")
enb=0x54321
cell=0x5432167
ran=0x123456
mme=0x89abcdef
nas=bytes.fromhex("07417108901010103254769802040400040201d011")
req=[ie(59,"reject","GlobalEnb",{"plmn":plmn,"enb":("macro",bits(enb,20))}),ie(64,"reject","LteTas",[{"tac":tac,"broadcasts":[plmn]}]),ie(137,"ignore","Paging","v128")]
resp=[ie(105,"reject","Gummeis",[{"plmns":[plmn],"groups":[bytes.fromhex("1234")],"codes":[b"\x56"]}]),ie(87,"ignore","Capacity",200)]
initial=[ie(8,"reject","EnbUeId",ran),ie(26,"reject","Nas",nas),ie(67,"reject","Tai",{"plmn":plmn,"tac":tac}),ie(100,"ignore","Ecgi",{"plmn":plmn,"cell":bits(cell,28)}),ie(134,"ignore","RrcCause","moSignalling")]
up=[ie(0,"reject","MmeUeId",mme),ie(8,"reject","EnbUeId",ran),ie(26,"reject","Nas",bytes.fromhex("0753080102030405060708")),ie(100,"ignore","Ecgi",{"plmn":plmn,"cell":bits(cell,28)}),ie(67,"ignore","Tai",{"plmn":plmn,"tac":tac})]
down=[ie(0,"reject","MmeUeId",mme),ie(8,"reject","EnbUeId",ran),ie(26,"reject","Nas",bytes.fromhex("0754"))]
for name,kind,proc,c,fields in [("setup-request","initiating",17,"reject",req),("setup-response","successful",17,"reject",resp),("initial-ue","initiating",12,"ignore",initial),("uplink-nas","initiating",13,"ignore",up),("downlink-nas","initiating",11,"ignore",down)]:
    pdu(name,kind,proc,c,fields)
