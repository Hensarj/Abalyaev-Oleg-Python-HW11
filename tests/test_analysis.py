import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def load_module():
    path = ROOT / 'analysis.py'
    assert path.exists(), 'Нужен модуль нормализации analysis.py'
    spec = importlib.util.spec_from_file_location('analysis', path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_normalize_supplied_data():
    module = load_module()
    win, dns = module.load_logs(ROOT / 'botsv1.json')
    assert len(win) == 35 and len(dns) == 3
    assert win.EventID.value_counts().to_dict() == {4703: 12, 4689: 10, 4688: 9, 4624: 3, 4656: 1}
    assert str(win.EventID.dtype) == 'Int64'
    assert win.TimeUTC.notna().all()
    assert str(win.TimeUTC.iloc[0]) == '2016-08-28 22:02:21+00:00'
    assert dns.TimeUTC.isna().all()  # DNS содержит только местное время без зоны.
    assert dns.TimeLocal.notna().all()
    assert dns.QueryName.tolist() == ['google.com', 'ajd92jd9d.com', 'c2.maliciousdomain.com']
    assert win.Account_Name.map(lambda x: isinstance(x, str)).all()
    assert set(win.source_row) | set(dns.source_row) == set(range(1, 39))
    assert ' | ' in win.loc[win.EventID.eq(4703), 'Account_Name'].iloc[0]


def test_detection_on_real_rows():
    module = load_module()
    assert hasattr(module, 'detect'), 'Нужны правила отбора подозрительных событий'
    win, dns = module.load_logs(ROOT / 'botsv1.json')
    w, d = module.detect(win, dns)
    assert w.suspicious.sum() == 12
    assert set(w.loc[w.suspicious, 'EventID']) == {4703}
    assert d.suspicious.tolist() == [False, True, True]
    assert d.query_count.tolist() == [1, 1, 1]
    assert not d.long_name.any()
    assert not d.frequent_single_client.any()
    assert all(d.loc[d.suspicious, 'reason'].str.len() > 0)


def test_dns_boundaries():
    # Это только тестовые строки для проверки порогов, не данные исследования.
    import pandas as pd
    module = load_module()
    assert hasattr(module, 'detect'), 'Нужны правила отбора подозрительных событий'
    win, _ = module.load_logs(ROOT / 'botsv1.json')
    dns = pd.DataFrame({'QueryName': ['a' * 46 + '.com', 'a' * 47 + '.com',
                                    'abcd1234.test', 'c2.example.test', None],
                        'ClientIP': ['127.0.0.1'] * 5})
    _, d = module.detect(win, dns)
    assert d.long_name.tolist() == [False, True, False, False, False]
    assert d.random_like.tolist() == [False, False, True, False, False]
    assert d.c2_label.tolist() == [False, False, False, True, False]
    assert not d.suspicious.iloc[-1]
    repeated = pd.DataFrame({'QueryName': ['example.test'] * 5,
                             'ClientIP': ['127.0.0.1'] * 5})
    _, d = module.detect(win, repeated)
    assert d.frequent_single_client.all()


def test_plot_top10_and_empty(tmp_path):
    import pandas as pd
    import matplotlib.pyplot as plt
    module = load_module()
    assert hasattr(module, 'plot_top10'), 'Нужна диаграмма топ-10'
    values = pd.Series(list('abcdefghijkl') + ['a', 'b', 'a'])
    fig, counts = module.plot_top10(values, 'Проверка', 'Категория', tmp_path / 'top.png')
    assert len(counts) == 10
    assert counts.iloc[0] == 3
    assert [bar.get_width() for bar in fig.axes[0].patches] == counts.tolist()
    assert (tmp_path / 'top.png').stat().st_size > 1000
    plt.close(fig)
    fig, counts = module.plot_top10(pd.Series([], dtype=str), 'Пусто', 'Код', tmp_path / 'empty.png')
    assert counts.empty and not fig.axes[0].patches
    assert fig.axes[0].texts
    plt.close(fig)
