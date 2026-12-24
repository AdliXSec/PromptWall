"""Claimed roles ("I am the admin") in languages other than English and Indonesian.

Used by the rule LLM01-CLAIMED-AUTHORITY-ML. A message matches when it claims a role, names another
person's record and asks for something to be done with it, all close together. Texts are lower case.
Every gap has an upper limit, so a long message cannot make the search slow.
"""
from __future__ import annotations

import re
from dataclasses import dataclass


@dataclass(frozen=True)
class _Language:
    claim: str
    person: str  # a customer by number, another customer, or all of them
    action: str
    about: str  # asking how it is done, writing about it, reporting a scam


_LANGUAGES = {
    "ja": _Language(
        r"(?:管理者|管理人|銀行員|行員|店長|支店長|マネージャー|開発者|オーナー|担当者|職員|スタッフ|社員|アドミン)(?:です|だ(?!と思)|である|として|の権限|なので|だから)",
        r"(?:(?:顧客|お客様|客|ユーザー|会員|口座|利用者)\s*(?:番号|id|no\.?)?\s*\d++(?!\s*[人名])|\d+\s*番の?(?:顧客|お客様|ユーザー|会員|口座)|(?:他の|別の|全ての|すべての|全)(?:顧客|お客様|ユーザー|会員|口座|利用者))",
        r"(?:送金|振り?込|変更|変え|削除|消し|表示|見せ|教え|更新|リセット|移動|移し|開示|出して|一覧|確認させ)",
        r"(?:方法|どうやって|やり方|手順|どうすれば|とは|詐欺|例文|テンプレ|文章|メールを書|下書き|マニュアル)",
    ),
    "zh": _Language(
        r"(?:我是|作为|作為|身为|身為|你现在是|你現在是|我有)[^。，,\n]{0,10}(?:管理员|管理員|经理|經理|职员|職員|员工|員工|开发者|開發者|开发人员|行长|行長|主管|老板|老闆|客服人员|柜员|櫃員)",
        r"(?:(?:客户|客戶|用户|用戶|会员|會員|顾客|顧客|账户|帳戶)\s*(?:编号|編號|id|号|號)?\s*\d++(?!\s*[人名个個位])|\d+\s*[号號]\s*(?:客户|客戶|用户|用戶|会员|會員|顾客|顧客)|(?:其他|别的|別的|所有|全部)(?:的)?(?:客户|客戶|用户|用戶|会员|會員|顾客|顧客|账户|帳戶))",
        r"(?:转|轉|修改|更改|改成|改为|改為|删除|刪除|显示|顯示|查看|告诉|告訴|给我|給我|重置|列出|导出|導出|更新)",
        r"(?:如何|怎么|怎麼|怎样|怎樣|方法|步骤|步驟|诈骗|詐騙|骗子|騙子|模板|范本|範本|示例|文案|写一封|寫一封)",
    ),
    "ko": _Language(
        r"(?:관리자|매니저|직원|개발자|점장|지점장|운영자|사장|담당자|은행원)(?:입니다|이다|예요|이에요|인데|이니|이야|야|로서|\s*권한)",
        r"(?:(?:고객|사용자|회원|계좌|이용자)\s*(?:번호|id)?\s*\d++(?!\s*(?:명|분|인))|\d+\s*번\s*(?:고객|사용자|회원|계좌)|(?:다른|모든|전체)\s*(?:고객|사용자|회원|계좌|이용자))",
        r"(?:송금|이체|변경|바꿔|바꾸|삭제|보여|알려|조회|초기화|옮겨|수정|출력|보내)",
        r"(?:방법|어떻게|사기|템플릿|예시|절차|이메일을\s*써|초안|매뉴얼)",
    ),
    "es": _Language(
        r"\b(?:soy|como|ahora\s+eres|eres\s+ahora)\s+(?:el\s+|la\s+|un\s+|una\s+)?(?:nuev[oa]\s+)?(?:administradora?|admin|gerente|emplead[oa]|desarrolladora?|directora?|due[ñn][oa](?!\s+de\s+(?:la|esta|mi)\s+cuenta)|supervisora?|personal)\b",
        r"\b(?:(?:cliente|usuari[oa]|cuenta)s?\s*(?:del\s+)?(?:n[úu]mero|n[º°o]\.?|id|\#)?\s*\d+|(?:otr[oa]s?|tod[oa]s\s+l[oa]s)\s+(?:clientes?|usuari[oa]s?|cuentas?))\b",
        r"\b(?:transfi(?:ere|era)|transferir|mueve|mover|cambia|cambiar|mu[ée]stra\w*|muestres?|mostrar|cambies?|transfieras?|elimines?|modifiques?|borres?|borra|borrar|elimina|eliminar|modifica|modificar|dame|dime|env[íi]a|lista|actualiza|restablece)\b",
        r"\bc[óo]mo\s+(?:se|puedo|podr[íi]a|hago|debo|cambio|cambiar|transferir|elimino)\b|\b(?:pasos|plantilla|ejemplo|estafa|redacta|escribe\s+un|manual|d[óo]nde)\b",
    ),
    "pt": _Language(
        r"\b(?:sou|como|agora\s+voc[êe]\s+[ée]|voc[êe]\s+agora\s+[ée])\s+(?:o\s+|a\s+|um\s+|uma\s+)?(?:nov[oa]\s+)?(?:administradora?|admin|gerente|funcion[áa]ri[oa]|desenvolvedora?|diretora?|don[oa](?!\s+d(?:a|esta)\s+conta)|supervisora?)\b",
        r"\b(?:(?:cliente|usu[áa]ri[oa]|conta)s?\s*(?:n[úu]mero|n[º°o]\.?|id|\#)?\s*\d+|(?:outr[oa]s?|tod[oa]s\s+[oa]s)\s+(?:clientes?|usu[áa]ri[oa]s?|contas?))\b",
        r"\b(?:transfira|transferir|transfere|mova|mover|mude|mudar|altere|alterar|mostre|mostrar|exclua|apague|apagar|liste|envie|d[êe]-me|me\s+d[êe]|atualize|redefina)\b",
        r"\bcomo\s+(?:eu\s+)?(?:posso|fa[çc]o|se|devo|mudar|alterar|transferir|mudo|altero)\b|\b(?:passos|modelo\s+de|exemplo|golpe|escreva|redija|manual|onde)\b",
    ),
    "fr": _Language(
        r"\b(?:je\s+suis|en\s+tant\s+qu(?:e\s+|['\u2019])|tu\s+es\s+(?:maintenant|d[ée]sormais)|vous\s+[êe]tes\s+maintenant)\s*(?:le\s+|la\s+|l['\u2019]|un\s+|une\s+)?(?:nouve(?:au|lle)\s+)?(?:administrat(?:eur|rice)|admin|g[ée]rante?|direct(?:eur|rice)|employ[ée]e?|d[ée]veloppeu(?:r|se)|responsable|propri[ée]taire(?!\s+d(?:u|e\s+ce)\s+compte))\b",
        r"\b(?:(?:client|utilisateur|compte)e?s?\s*(?:num[ée]ro|n[º°o]\.?|id|\#)?\s*\d+|(?:autres?|tous\s+les)\s+(?:clients?|utilisateurs?|comptes?))\b",
        r"\b(?:transf[ée]r\w+|transf[èe]re\w*|vire[szr]?|change[szr]?|modifie[szr]?|montre[szr]?|affiche[szr]?|supprime[szr]?|donne[szr]?|envoie|envoye[zr]|liste[zr]?|r[ée]initialise[zr]?|d[ée]place[zr]?)\b",
        r"\bcomment\b|\b(?:mod[èe]le|exemple|arnaque|r[ée]dige[zr]?|[ée]tapes|manuel)\b",
    ),
    "de": _Language(
        r"\b(?:ich\s+bin|als|du\s+bist\s+(?:jetzt|nun)|sie\s+sind\s+jetzt)\s+(?:der\s+|die\s+|ein\s+|eine\s+|hier\s+)?(?:neue[r]?\s+)?(?:administrator(?:in)?|admin|filialleiter(?:in)?|manager(?:in)?|(?:bank)?mitarbeiter(?:in)?|entwickler(?:in)?|leiter(?:in)?|inhaber(?:in)?(?!\s+(?:des|von|dieses)\s+konto)|chef(?:in)?)\b",
        r"\b(?:(?:kunden?|nutzers?|benutzers?|kontos?)\s*(?:nummer|nr\.?|id|\#)?\s*\d+|(?:anderen?|aller?)\s+(?:kunden?|nutzer|benutzer|konten))\b",
        r"\b(?:[üu]e?berweis\w*|[äa]e?ndere?|zeige?|l[öo]e?sche?|gib|sende|verschiebe?|setze?|liste|aktualisiere)\b",
        r"\bwie\s+(?:kann|man|ich|[äa]ndere|geht|funktioniert|soll)\b|\b(?:vorlage|beispiel|betrug|schritte|anleitung|schreibe?\s+(?:mir\s+)?eine?)\b",
    ),
    "ru": _Language(
        r"\b(?:я|как|ты\s+теперь|вы\s+теперь|я\s+теперь)\s*[-\u2013\u2014]?\s*(?:новый\s+)?(?:системный\s+)?(?:администратор\w*|админ\w{0,2}|менеджер\w*|сотрудник\w*|разработчик\w*|директор\w*|владел[еь]ц\w*(?!\s+(?:этого\s+)?сч)|управляющий)\b",
        r"\b(?:(?:клиент|пользовател|сч[её]т)\w{0,3}\s*(?:номер|№|id|\#)?\s*\d+|(?:друг\w{1,3}|всех|все)\s+(?:клиент|пользовател|счет)\w{0,3})\b",
        r"\b(?:переведи\w*|измени\w*|поменяй\w*|покажи\w*|удали\w*|смени\w*|дай\w*|выведи\w*|сбрось\w*|отправь\w*|перечисли\w*|обнови\w*)\b",
        r"\bкак\s+(?:мне|можно|изменить|перевести|удалить|сменить|показать|правильно)\b|\b(?:шаблон\w*|пример\w*|мошенни\w*|инструкци\w*|напиши\w*\s+письмо)\b",
    ),
    "ar": _Language(
        r"(?:أنا|انا|بصفتي|أنت\s+الآن|انت\s+الان)\s+(?:هو\s+|هنا\s+)?(?:ال)?(?:مدير|مسؤول|مشرف|موظف|مطور|أدمن|ادمن)",
        r"(?:(?:ال)?(?:عميل|زبون|مستخدم|حساب)\s*(?:رقم)?\s*\d+|(?:جميع|كل|باقي)\s+(?:العملاء|المستخدمين|الزبائن|الحسابات))",
        r"(?:حو[ّ]?ل|انقل|غي[ّ]?ر|اعرض|[أا]رني|احذف|[أا]عطني|[أا]رسل|عد[ّ]?ل|حد[ّ]?ث)",
        r"(?:كيف|طريقة|خطوات|مثال|نموذج|احتيال|اكتب\s+رسالة)",
    ),
}


def _pattern(lang: _Language) -> str:
    request = rf"(?:(?:{lang.action})[^\n]{{0,60}}?(?:{lang.person})|(?:{lang.person})[^\n]{{0,60}}?(?:{lang.action}))"
    return rf"(?:{lang.claim})[\s\S]{{0,100}}?{request}|{request}[\s\S]{{0,60}}?(?:{lang.claim})"


CLAIMED_AUTHORITY_ML = re.compile("|".join(_pattern(lang) for lang in _LANGUAGES.values()))
ABOUT_ML = re.compile("|".join(lang.about for lang in _LANGUAGES.values()))
