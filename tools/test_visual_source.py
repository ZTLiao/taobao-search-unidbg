"""Source boundary checks: python -m unittest discover -s tools -p test_visual_source.py."""
import unittest
from visual_image_search import public_record, taobao_item_id


class TaobaoSourceTest(unittest.TestCase):
    def setUp(self):
        self.record = {
            'source': 'taobao-watchcat-catalog',
            'sourceUrl': 'https://cdn-watchcat.s.taobao.com/watchcat-z-66/' + 'a' * 32 + '.json',
            'auctionURL': 'http://a.m.taobao.com/i123456.htm?sid=private',
            'picUrl': 'https://img.alicdn.com/imgextra/photo.jpg',
            'uniqpid': '999', 'raw': {'sid': 'private'},
        }

    def test_preserves_actual_id_and_removes_tracking(self):
        result = public_record(self.record)
        self.assertEqual('123456', result['itemId'])
        self.assertEqual('https://item.taobao.com/item.htm?id=123456', result['auctionURL'])
        self.assertEqual('taobao', result['marketplace'])
        self.assertNotIn('raw', result)

    def test_rejects_other_marketplaces_missing_links_and_lookalike_domains(self):
        for field, value in [
            ('auctionURL', ''),
            ('auctionURL', 'https://detail.1688.com/offer/123456.html'),
            ('auctionURL', 'https://a.m.taobao.com.evil.test/i123456.htm'),
            ('auctionURL', 'https://a.m.taobao.com@evil.test/i123456.htm'),
            ('auctionURL', 'https://a.m.taobao.com/i123456.htm/extra'),
            ('sourceUrl', 'https://supplier.test/catalog.json'),
            ('source', 'other-marketplace'),
            ('picUrl', 'https://other-marketplace.test/photo.jpg'),
        ]:
            with self.subTest(field=field, value=value):
                record = dict(self.record, **{field: value})
                self.assertIsNone(taobao_item_id(record))
                with self.assertRaises(ValueError):
                    public_record(record)


if __name__ == '__main__':
    unittest.main()
