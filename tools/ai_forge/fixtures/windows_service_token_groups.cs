// Read-only token group observation. A TOKEN_QUERY handle is sufficient;
// never duplicate tokens, enable privileges or use WindowsPrincipal.IsInRole
// (which may require TOKEN_DUPLICATE for a query-only primary token).
using System;
using System.Runtime.InteropServices;

internal static class FixtureTokenGroups {
    const uint TokenGroupsClass=2, TokenRestrictedSidsClass=11, MaximumBytes=1024*1024, MaximumGroups=2048;
    const uint Enabled=0x4, DenyOnly=0x10;
    static readonly byte[] Administrators={1,2,0,0,0,0,0,5,32,0,0,0,32,2,0,0};
    [StructLayout(LayoutKind.Sequential)] struct SidAndAttributes { public IntPtr sid; public uint attributes; }
    [StructLayout(LayoutKind.Sequential)] struct TokenGroupsLayout { public uint count; public SidAndAttributes first; }
    static readonly int First=Marshal.OffsetOf(typeof(TokenGroupsLayout),"first").ToInt32();
    static readonly int Stride=Marshal.SizeOf(typeof(SidAndAttributes));
    [DllImport("advapi32.dll",SetLastError=true)]
    static extern bool GetTokenInformation(IntPtr token,uint kind,IntPtr data,uint size,out uint returned);
    static void Check(bool good){if(!good)throw new InvalidOperationException("token group observation unavailable or malformed");}
    static ulong Address(IntPtr p){return IntPtr.Size==4?unchecked((uint)p.ToInt32()):unchecked((ulong)p.ToInt64());}

    // Read-only mandatory integrity SID parser, shared by medium/high role
    // observations. The pointer must be within the returned token buffer.
    // No elevated telemetry/watchdog dependency is needed for token query.
    internal static uint ParseIntegrity(IntPtr data,uint used){
        Check(data!=IntPtr.Zero&&used>=IntPtr.Size+12&&used<=4096);
        IntPtr sid=Marshal.ReadIntPtr(data);ulong start=Address(data),addr=Address(sid);Check(addr>=start);
        ulong offset=addr-start;Check(offset>=(ulong)Marshal.SizeOf(typeof(SidAndAttributes))&&offset<=used-12u&&offset%4==0);
        Check(Marshal.ReadByte(sid,0)==1&&Marshal.ReadByte(sid,1)==1);
        for(int i=2;i<7;i++)Check(Marshal.ReadByte(sid,i)==0);
        Check(Marshal.ReadByte(sid,7)==16);return unchecked((uint)Marshal.ReadInt32(sid,8));
    }

    // Native-format validation is separate from the query for adversarial
    // fixtures, and uses the returned byte count rather than allocation size.
    internal static bool ParseEnabledAdministrator(IntPtr buffer,uint used){
        Check(buffer!=IntPtr.Zero&&used>=(uint)First&&used<=MaximumBytes&&
            ((IntPtr.Size==8&&First==8&&Stride==16)||(IntPtr.Size==4&&First==4&&Stride==8)));
        uint count=unchecked((uint)Marshal.ReadInt32(buffer));
        Check(count<=MaximumGroups&&count<=(used-(uint)First)/(uint)Stride);
        uint tableEnd=(uint)First+count*(uint)Stride;
        ulong start=Address(buffer);
        bool seen=false,enabled=false;
        for(uint i=0;i<count;i++){
            int entry=First+checked((int)i)*Stride;
            IntPtr sid=Marshal.ReadIntPtr(buffer,entry);
            uint flags=unchecked((uint)Marshal.ReadInt32(buffer,entry+IntPtr.Size));
            ulong address=Address(sid);
            Check(sid!=IntPtr.Zero&&address>=start);
            ulong offset=address-start;
            Check(offset>=tableEnd&&offset<=used-8u&&offset%4==0);
            byte revision=Marshal.ReadByte(sid,0),subCount=Marshal.ReadByte(sid,1);
            Check(revision==1&&subCount<=15);
            uint length=8u+4u*subCount;
            Check(length<=used-offset);
            if(length!=Administrators.Length)continue;
            bool administrator=true;
            for(int j=0;j<Administrators.Length;j++)if(Marshal.ReadByte(sid,j)!=Administrators[j]){administrator=false;break;}
            if(!administrator)continue;
            Check(!seen&&(flags&(Enabled|DenyOnly))!=(Enabled|DenyOnly));
            seen=true;enabled=(flags&Enabled)!=0&&(flags&DenyOnly)==0;
        }
        // A missing, disabled or deny-only Administrators SID is non-admin;
        // every malformed/ambiguous observation instead throws (HOLD).
        return seen&&enabled;
    }

    // Enabled membership is insufficient for a token with a restricting SID
    // list. This fixture supports ordinary/filtered split tokens only. Query
    // the actual restricting list, not TokenHasRestrictions (which also flags
    // UAC filtered tokens). Windows may return just the four-byte empty count.
    internal static void RequireEmptyRestrictingSids(IntPtr buffer,uint used){
        Check(buffer!=IntPtr.Zero&&(used==4||used==(uint)First)&&Marshal.ReadInt32(buffer)==0);
    }
    static void CheckRestrictingSids(IntPtr token){
        uint size;bool sizing=GetTokenInformation(token,TokenRestrictedSidsClass,IntPtr.Zero,0,out size);
        Check(!sizing&&Marshal.GetLastWin32Error()==122&&size>=4&&size<=MaximumBytes);
        IntPtr buffer=Marshal.AllocHGlobal((int)size);
        try{
            uint used;Check(GetTokenInformation(token,TokenRestrictedSidsClass,buffer,size,out used)&&used>=4&&used<=size);
            RequireEmptyRestrictingSids(buffer,used);
        }finally{Marshal.FreeHGlobal(buffer);}
    }
    internal static bool HasEnabledAdministrator(IntPtr token){
        Check(token!=IntPtr.Zero);
        CheckRestrictingSids(token);
        uint size;bool sizing=GetTokenInformation(token,TokenGroupsClass,IntPtr.Zero,0,out size);
        Check(!sizing&&Marshal.GetLastWin32Error()==122&&size>=(uint)First&&size<=MaximumBytes);
        IntPtr buffer=Marshal.AllocHGlobal((int)size);
        try{
            uint used;Check(GetTokenInformation(token,TokenGroupsClass,buffer,size,out used)&&used>=(uint)First&&used<=size);
            return ParseEnabledAdministrator(buffer,used);
        }finally{Marshal.FreeHGlobal(buffer);}
    }
}
