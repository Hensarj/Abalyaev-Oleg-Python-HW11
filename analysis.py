"""Подготовка и анализ предоставленного учебного botsv1.json."""
import json
from pathlib import Path

import pandas as pd
import matplotlib.pyplot as plt
import seaborn as sns


def load_logs(path):
    with Path(path).open(encoding='utf-8') as file:
        records = json.load(file)
    df = pd.json_normalize([row['result'] for row in records])
    df.insert(0, 'source_row', range(1, len(df) + 1))
    # Списки сохраняем целиком: первый элемент не всегда единственный актор.
    for column in df:
        df[column] = df[column].map(
            lambda value: ' | '.join(map(str, value)) if isinstance(value, list) else value)
    df['EventID'] = pd.to_numeric(df['EventCode'], errors='coerce').astype('Int64')
    # В этом файле MDT означает UTC−06:00. Не угадываем зону для DNS.
    df['TimeUTC'] = pd.to_datetime(
        df['_time'].str.replace(' MDT', ' -0600', regex=False),
        format='%Y-%m-%d %H:%M:%S.%f %z', errors='coerce', utc=True)
    months = {'january': 1, 'february': 2, 'march': 3, 'april': 4,
              'may': 5, 'june': 6, 'july': 7, 'august': 8,
              'september': 9, 'october': 10, 'november': 11, 'december': 12}
    parts = {name: pd.to_numeric(df['date_' + source], errors='coerce')
             for name, source in [('year', 'year'), ('day', 'mday'),
                                  ('hour', 'hour'), ('minute', 'minute'), ('second', 'second')]}
    parts['month'] = df['date_month'].str.lower().map(months)
    df['TimeLocal'] = pd.to_datetime(pd.DataFrame(parts), errors='coerce')
    win = df.loc[df['LogName'].eq('Security')].copy()
    dns = df.loc[df['LogName'].eq('DNS')].copy()
    if len(win) + len(dns) != len(df):
        raise ValueError('В файле есть неподдерживаемые типы логов')
    dns['QueryNameRaw'] = dns['QueryName']
    dns['QueryName'] = dns['QueryName'].astype('string').str.strip().str.lower().str.rstrip('.')
    return win, dns


WATCH_IDS = {
    4625: 'Неудачный вход', 4672: 'Назначены специальные привилегии',
    4720: 'Создана учётная запись', 4728: 'Добавление в глобальную группу',
    4732: 'Добавление в локальную группу', 4756: 'Добавление в универсальную группу',
    1102: 'Очищен журнал аудита', 4703: 'Изменены привилегии токена',
}


def detect(win, dns):
    win, dns = win.copy(), dns.copy()
    win['reason'] = win['EventID'].map(WATCH_IDS).fillna('')
    win['suspicious'] = win['reason'].ne('')
    names = dns['QueryName'].astype('string').fillna('')
    labels = names.str.split('.').str[0]
    dns['domain_length'] = names.str.len()
    dns['query_count'] = dns.groupby('QueryName')['QueryName'].transform('size').fillna(0).astype(int)
    dns['client_count'] = dns.groupby('QueryName')['ClientIP'].transform('nunique').fillna(0).astype(int)
    dns['long_name'] = dns['domain_length'].gt(50)
    # Простая эвристика, а не доказательство DGA: длинная метка с буквами и цифрами.
    dns['random_like'] = (labels.str.len().ge(8) & labels.str.contains(r'[a-z]')
                          & labels.str.count(r'[0-9]').ge(3))
    dns['c2_label'] = names.str.split('.').map(lambda parts: 'c2' in parts[:-2])
    dns['frequent_single_client'] = dns['query_count'].ge(5) & dns['client_count'].eq(1)
    rules = {'long_name': 'Имя длиннее 50 символов',
             'random_like': 'Метка ≥8 символов, ≥3 цифр и буквы',
             'c2_label': 'Поддомен c2 (слабый лексический признак)',
             'frequent_single_client': '≥5 запросов одного имени от единственного клиента'}
    dns['reason'] = dns.apply(lambda row: '; '.join(text for flag, text in rules.items() if row[flag]), axis=1)
    dns['suspicious'] = dns['reason'].ne('')
    return win, dns


def plot_top10(values, title, ylabel, path):
    # При равной частоте — алфавитный порядок, чтобы результат был устойчивым.
    table = values.dropna().astype(str).value_counts().rename_axis('value').reset_index(name='count')
    table = table.sort_values(['count', 'value'], ascending=[False, True]).head(10)
    counts = table.set_index('value')['count']
    sns.set_theme(style='whitegrid', font='DejaVu Sans')
    fig, ax = plt.subplots(figsize=(11, 4))
    if counts.empty:
        ax.text(0.5, 0.5, 'По выбранным правилам событий нет', ha='center', transform=ax.transAxes)
    else:
        sns.barplot(x=counts.values, y=counts.index, color='#4C72B0', ax=ax)
        ax.bar_label(ax.containers[0], padding=4, fmt='%.0f')
        ax.set_xlim(0, counts.max() * 1.15)
    ax.set(title=title, xlabel='Количество событий', ylabel=ylabel)
    ax.xaxis.set_major_locator(plt.MaxNLocator(integer=True))
    fig.tight_layout()
    fig.savefig(path, dpi=150, bbox_inches='tight')
    return fig, counts
