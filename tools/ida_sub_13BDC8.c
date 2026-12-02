__int64 __fastcall sub_13BDC8(__int64 a1)
{
  __int64 result; // x0

  if ( (byte_312700 & 1) == 0 ) /*0x13bde4*/
  {
    off_2DA340(byte_312499, 55, (_BYTE *)qword_30C10 + 4, (_BYTE *)qword_30C10 + 2, 2u, 163); /*0x13be18*/
    ((void (__fastcall *)(_BYTE *, int, _BYTE *, _BYTE *, unsigned int, char))off_2DA348[0])( /*0x13be44*/
      byte_3124D8,
      18,
      (_BYTE *)&qword_30C10[7] + 3,
      word_24C42,
      4u,
      129);
    ((void (__fastcall *)(_BYTE *, int, _BYTE *, _BYTE *, unsigned int, char))off_2DA350)( /*0x13be70*/
      byte_3124EA,
      75,
      (_BYTE *)&qword_30C10[9] + 7,
      (_BYTE *)&qword_30C10[9] + 5,
      2u,
      167);
    off_2DA340(byte_312540, 27, (_BYTE *)&qword_30C10[19] + 2, (_BYTE *)&dword_24A24 + 2, 4u, 69); /*0x13be9c*/
    ((void (__fastcall *)(_BYTE *, int, _BYTE *, _BYTE *, unsigned int, char))off_2DA350)( /*0x13bec8*/
      byte_31255B,
      59,
      (_BYTE *)&qword_30C10[22] + 7,
      (_BYTE *)&qword_30C10[22] + 5,
      2u,
      171);
    ((void (__fastcall *)(_BYTE *, int, _BYTE *, _BYTE *, unsigned int, char))off_2DA348[0])( /*0x13bef4*/
      byte_3125A0,
      20,
      (_BYTE *)&qword_30C10[30] + 5,
      (_BYTE *)&qword_30C10[30] + 2,
      3u,
      9);
    ((void (__fastcall *)(_BYTE *, int, _BYTE *, _BYTE *, unsigned int, char))off_2DA350)( /*0x13bf20*/
      byte_3125B4,
      41,
      (_BYTE *)&qword_30C10[33] + 4,
      (_BYTE *)&qword_30C10[33] + 1,
      3u,
      203);
    ((void (__fastcall *)(_BYTE *, int, _BYTE *, _BYTE *, unsigned int, char))off_2DA350)( /*0x13bf4c*/
      byte_3125E8,
      7,
      (_BYTE *)&qword_30C10[38] + 5,
      (_BYTE *)&qword_24C48[8] + 6,
      4u,
      205);
    off_2DA340(byte_3125EF, 8, &qword_24FA8[71], (_BYTE *)&qword_30C10[39] + 4, 3u, 179); /*0x13bf78*/
    ((void (__fastcall *)(_BYTE *, int, _BYTE *, _BYTE *, unsigned int, char))off_2DA348[0])( /*0x13bfa4*/
      byte_3125F7,
      65,
      (_BYTE *)&qword_30C10[40] + 1,
      (_BYTE *)&qword_30C10[39] + 7,
      2u,
      21);
    off_2DA340(byte_312640, 64, &dword_30D94, (_BYTE *)&loc_30D90 + 2, 2u, 83); /*0x13bfd0*/
    ((void (__fastcall *)(_BYTE *, int, _BYTE *, _BYTE *, unsigned int, char))off_2DA348[0])( /*0x13bffc*/
      byte_312688,
      5,
      (_BYTE *)&qword_30DA0[6] + 7,
      (_BYTE *)&qword_30DA0[6] + 4,
      3u,
      99);
    off_2DA340(byte_31268D, 6, (_BYTE *)&qword_30DA0[7] + 6, (_BYTE *)&qword_30DA0[7] + 4, 2u, 197); /*0x13c028*/
    off_2DA340(byte_312693, 39, (_BYTE *)&qword_30DA0[8] + 7, (_BYTE *)&qword_30DA0[8] + 4, 3u, 3); /*0x13c054*/
    ((void (__fastcall *)(_BYTE *, int, _BYTE *, _BYTE *, unsigned int, char))off_2DA350)( /*0x13c080*/
      byte_3126C8,
      40,
      (_BYTE *)&qword_30DA0[13] + 6,
      (_BYTE *)&qword_24A10 + 6,
      4u,
      5);
    byte_312700 = 1; /*0x13c088*/
  }
  result = (*(__int64 (__fastcall **)(__int64, _BYTE *))(*(_QWORD *)a1 + 48LL))(a1, byte_312499); /*0x13c0a0*/
  if ( result ) /*0x13c0a4*/
  {
    result = (*(__int64 (__fastcall **)(__int64, __int64))(*(_QWORD *)a1 + 168LL))(a1, result); /*0x13c0b8*/
    qword_3124D0 = result; /*0x13c0c0*/
    if ( result ) /*0x13c0c4*/
    {
      qword_312538 = (*(__int64 (__fastcall **)(__int64, __int64, _BYTE *, _BYTE *))(*(_QWORD *)a1 + 904LL))( /*0x13c104*/
                       a1,
                       result,
                       byte_3124D8,
                       byte_3124EA);
      qword_312598 = (*(__int64 (__fastcall **)(__int64, __int64, _BYTE *, _BYTE *))(*(_QWORD *)a1 + 904LL))( /*0x13c130*/
                       a1,
                       qword_3124D0,
                       byte_312540,
                       byte_31255B);
      qword_3125E0 = (*(__int64 (__fastcall **)(__int64, __int64, _BYTE *, _BYTE *))(*(_QWORD *)a1 + 904LL))( /*0x13c15c*/
                       a1,
                       qword_3124D0,
                       byte_3125A0,
                       byte_3125B4);
      qword_312638 = (*(__int64 (__fastcall **)(__int64, __int64, _BYTE *, _BYTE *))(*(_QWORD *)a1 + 904LL))( /*0x13c174*/
                       a1,
                       qword_3124D0,
                       byte_3125EF,
                       byte_3125F7);
      if ( !qword_312638 && (*(__int64 (__fastcall **)(__int64))(*(_QWORD *)a1 + 120LL))(a1) ) /*0x13c188*/
        (*(void (__fastcall **)(__int64))(*(_QWORD *)a1 + 136LL))(a1); /*0x13c19c*/
      qword_312680 = (*(__int64 (__fastcall **)(__int64, __int64, _BYTE *, _BYTE *))(*(_QWORD *)a1 + 904LL))( /*0x13c1c8*/
                       a1,
                       qword_3124D0,
                       byte_3125E8,
                       byte_312640);
      if ( !qword_312680 && (*(__int64 (__fastcall **)(__int64))(*(_QWORD *)a1 + 120LL))(a1) ) /*0x13c1dc*/
        (*(void (__fastcall **)(__int64))(*(_QWORD *)a1 + 136LL))(a1); /*0x13c1f0*/
      qword_3126C0 = (*(__int64 (__fastcall **)(__int64, __int64, _BYTE *, _BYTE *))(*(_QWORD *)a1 + 904LL))( /*0x13c21c*/
                       a1,
                       qword_3124D0,
                       byte_312688,
                       byte_312693);
      if ( !qword_3126C0 && (*(__int64 (__fastcall **)(__int64))(*(_QWORD *)a1 + 120LL))(a1) ) /*0x13c230*/
        (*(void (__fastcall **)(__int64))(*(_QWORD *)a1 + 136LL))(a1); /*0x13c244*/
      result = (*(__int64 (__fastcall **)(__int64, __int64, _BYTE *, _BYTE *))(*(_QWORD *)a1 + 904LL))( /*0x13c268*/
                 a1,
                 qword_3124D0,
                 byte_31268D,
                 byte_3126C8);
      qword_3126F0 = result; /*0x13c270*/
      if ( !result ) /*0x13c274*/
      {
        result = (*(__int64 (__fastcall **)(__int64))(*(_QWORD *)a1 + 120LL))(a1); /*0x13c294*/
        if ( result ) /*0x13c298*/
          return (*(__int64 (__fastcall **)(__int64))(*(_QWORD *)a1 + 136LL))(a1); /*0x13c2b4*/
      }
    }
  }
  return result; /*0x13c284*/
}