__int64 __usercall sub_504DC@<X0>(
        int a1@<W8>,
        __int64 a2,
        __int64 a3,
        __int64 a4,
        __int64 a5,
        __int64 a6,
        __int64 a7,
        __int64 a8,
        __int64 a9,
        int a10)
{
  int v10; // w19

  LODWORD(STACK[0x2A8]) = a1; /*0x504e0*/
  if ( a10 == 9 ) /*0x50508*/
    JUMPOUT(0x5050C); /*0x5050c*/
  LODWORD(STACK[0x2A4]) = 227; /*0x52720*/
  LODWORD(STACK[0x2A4]) += v10; /*0x5272c*/
  return ((__int64 (*)(void))((char *)&loc_52738 + 276LL - SLODWORD(STACK[0x2A4])))();
}