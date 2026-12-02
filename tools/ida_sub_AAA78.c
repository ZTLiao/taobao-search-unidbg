__int64 sub_AAA78()
{
  int v0; // w19
  __int64 v1; // x21
  __int64 v2; // x29
  __int64 v3; // x0
  __int64 v4; // x1
  __int64 v5; // x2
  __int64 v6; // x3
  __int64 v7; // x4
  __int64 result; // x0
  __int64 v9; // x0
  int v10; // w8
  int v11; // [xsp+28h] [xbp+28h]

  ((void (__fastcall *)(void *, __int64, char *, __int64 *, __int64, __int64))off_231C80[6 - v0])( /*0xaaac0*/
    &unk_309208,
    6,
    (char *)&qword_2A438[101] + 2,
    &qword_2A438[101],
    2,
    163);
  ((void (__fastcall *)(void *, __int64, __int64 *, __int16 *, __int64, __int64))off_231C80[7 - v0])( /*0xaab0c*/
    &unk_30920E,
    5,
    &qword_2A438[102],
    word_24C42,
    4,
    129);
  ((void (__fastcall *)(void *, __int64, char *, char *, __int64, __int64))off_231C80[8 - v0])( /*0xaab58*/
    &unk_309213,
    5,
    (char *)&qword_2A438[102] + 7,
    (char *)&qword_2A438[102] + 5,
    2,
    167);
  ((void (__fastcall *)(void *, __int64, char *, char *, __int64, __int64))off_231C80[6 - v0])( /*0xaaba4*/
    &unk_309218,
    4,
    (char *)&qword_24C48[5] + 6,
    (char *)&dword_24A24 + 2,
    4,
    69);
  ((void (__fastcall *)(void *, __int64, char *, char *, __int64, __int64))off_231C80[8 - v0])( /*0xaabf0*/
    &unk_30921C,
    2,
    (char *)&qword_2A438[103] + 6,
    (char *)&qword_2A438[103] + 4,
    2,
    171);
  ((void (__fastcall *)(void *, __int64, char *, __int64 *, __int64, __int64))off_231C80[7 - v0])( /*0xaac3c*/
    &unk_30921E,
    4,
    (char *)&qword_24BA0[2] + 2,
    &qword_2A438[104],
    3,
    9);
  ((void (__fastcall *)(void *, __int64, char *, char *, __int64, __int64))off_231C80[8 - v0])( /*0xaac88*/
    &unk_309222,
    5,
    (char *)&qword_2A438[104] + 6,
    (char *)&qword_2A438[104] + 3,
    3,
    203);
  ((void (__fastcall *)(void *, __int64, char *, char *, __int64, __int64))off_231C80[8 - v0])( /*0xaacd4*/
    &unk_309227,
    9,
    (char *)&qword_2A438[105] + 3,
    (char *)&qword_24C48[8] + 6,
    4,
    205);
  ((void (__fastcall *)(void *, __int64, char *, char *, __int64, __int64))off_231C80[6 - v0])( /*0xaad20*/
    &unk_309230,
    4,
    (char *)&qword_24BA0[6] + 2,
    (char *)&qword_2A438[106] + 4,
    3,
    179);
  ((void (__fastcall *)(void *, __int64, char *, char *, __int64, __int64))off_231C80[7 - v0])( /*0xaad6c*/
    &unk_309234,
    4,
    (char *)&loc_24C24 + 2,
    (char *)&qword_2A438[106] + 7,
    2,
    21);
  v3 = ((__int64 (__fastcall *)(void *, __int64, char *, char *, __int64, __int64))off_231C80[6 - v0])( /*0xaadb8*/
         &unk_309238,
         4,
         (char *)&qword_24C48[11] + 6,
         (char *)&qword_2A438[107] + 1,
         2,
         83);
  byte_30923C = 1; /*0xaadcc*/
  v11 = v0 ^ 0x29; /*0xaadd8*/
  while ( 2 ) /*0xac59c*/
  {
    switch ( v11 ) /*0xac59c*/
    {
      case 15: /*0xac59c*/
        *(_QWORD *)(v1 + 48) = *(_QWORD *)(v1 + 368) + 88LL; /*0xadf84*/
        v3 = (**(__int64 (__fastcall ***)(_QWORD, _QWORD))(v1 + 48))(*(_QWORD *)(v1 + 368), *(_QWORD *)(v1 + 248)); /*0xac388*/
        v10 = 1 << (*(_DWORD *)(v2 - 84) & 0x1F); /*0xac39c*/
        if ( (v10 & (v10 - 1)) != 0 ) /*0xac3a8*/
          v11 = 20 - v0; /*0xac3c4*/
        else
          v11 = v0 ^ 0xB5; /*0xac3b4*/
        continue; /*0xac3b8*/
      case 17: /*0xac59c*/
        *(_DWORD *)(v2 - 48) = 199; /*0xab1dc*/
        *(_DWORD *)(v2 - 48) += v0; /*0xab1e8*/
        result = ((__int64 (__fastcall *)(__int64, __int64, __int64, __int64, __int64))((char *)&loc_AB1F4 /*0xab208*/
                                                                                      + 248LL
                                                                                      - *(int *)(v2 - 48)))(
                   v3,
                   v4,
                   v5,
                   v6,
                   v7);
        break; /*0xab208*/
      case 29: /*0xac59c*/
        result = ((__int64 (__fastcall *)(__int64))((char *)*(&off_231AC0 + 38 - v0) + 219))(v3); /*0xadaf0*/
        break; /*0xadaf0*/
      case 30: /*0xac59c*/
        *(_DWORD *)(v2 - 48) = 135; /*0xade24*/
        *(_DWORD *)(v2 - 48) += v0; /*0xade30*/
        result = ((__int64 (__fastcall *)(_QWORD, __int64, __int64, __int64, __int64))((char *)&loc_ADE3C /*0xade50*/
                                                                                     + *(int *)(v2 - 48)
                                                                                     - 92))(
                   *(int *)(v2 - 48),
                   v4,
                   v5,
                   v6,
                   v7);
        break; /*0xade50*/
      case 33: /*0xac59c*/
        v9 = (**(__int64 (__fastcall ***)(_QWORD, __int64))(v1 + 144))(*(_QWORD *)(v1 + 368), 38); /*0xabd04*/
        if ( *(_QWORD *)(v1 + 272) ) /*0xabd08*/
        {
          if ( **(_QWORD **)(v1 + 272) ) /*0xabd3c*/
            result = ((__int64 (__fastcall *)(__int64))((char *)*(&off_231AC0 + 17 - v0) + 179))(v9); /*0xabdc4*/
          else
            result = ((__int64 (__fastcall *)(__int64))((char *)*(&off_231AC0 + 16 - v0) + 81))(v9); /*0xabd68*/
        }
        else
        {
          result = ((__int64 (__fastcall *)(__int64))((char *)*(&off_231AC0 + 30 - v0) + 207))(v9); /*0xabd34*/
        }
        break; /*0xabd34*/
      case 34: /*0xac59c*/
        if ( **(_DWORD **)(v1 + 168) ) /*0xadc98*/
        {
          result = ((__int64 (__fastcall *)(__int64, __int64, __int64, __int64, __int64))((char *)*(&off_231AC0 + 24 - v0) /*0xab828*/
                                                                                        + 109))(
                     v3,
                     v4,
                     v5,
                     v6,
                     v7);
        }
        else
        {
          *(_DWORD *)(v2 - 48) = 207; /*0xab830*/
          *(_DWORD *)(v2 - 48) += v0; /*0xab83c*/
          result = ((__int64 (__fastcall *)(__int64, __int64, __int64, __int64, __int64))((char *)&loc_AB848 /*0xab85c*/
                                                                                        + (*(int *)(v2 - 48) ^ 0xE4LL)))(
                     v3,
                     v4,
                     v5,
                     v6,
                     v7);
        }
        break; /*0xab828*/
      default:
        *(_DWORD *)(v2 - 48) = 139; /*0xae0b4*/
        *(_DWORD *)(v2 - 48) += v0; /*0xae0c0*/
        result = ((__int64 (__fastcall *)(__int64))((char *)&loc_AE0CC + (*(int *)(v2 - 48) ^ 0xA0LL)))(v3); /*0xae0e0*/
        break; /*0xae0e0*/
    }
    break;
  }
  return result;
}