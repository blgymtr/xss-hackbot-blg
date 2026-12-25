"""Built-in wordlists.

HIDDEN_PARAMS: 376 parameter names used by the "Find hidden params" feature
(wordlist + params discovered from page forms / site JavaScript).
"""

_HIDDEN_CANDIDATES = """
q query search s keyword keywords k term terms text txt input value val v name title
desc description message msg content body data payload string str pattern find filter
sort order orderby order_by sortby sort_by dir direction limit offset page p pg page_num
pagenum pagenumber start end from to count num number n size max min len length index idx
id ids item items object obj ref reference uid user user_id userid username account
account_id member member_id profile customer customer_id email mail phone mobile address
city state country zip postal code token key apikey api_key secret session sid auth
access_token refresh_token csrf nonce state redirect redirect_uri redir return return_to
return_url next next_url url uri link href src source target dest destination goto go back
continue callback cb jsonp jsonp_callback callbackurl callback_url webhook notify
notify_url returnurl success success_url error error_url cancel cancel_url fail failure
exit out out_url external external_url host domain site origin referer referrer ref_url
from_url image img image_url img_url avatar avatar_url file filename file_name path filepath
file_path folder folder_path directory upload download load include inc import export
template tpl view display show hide mode action method type kind format fmt output outfmt
render preview debug test dev stage env version ver lang language locale lang_code
country_code currency time timezone date timestamp since until after before fields columns
select where table db database model class controller handler function func method_name fn
cmd command exec execute run eval code_exec javascript html css style theme color colorhex
palette template_name layout widget component module plugin addon extension ext app
application page_id pageid post post_id postid article article_id news blog topic tag tags
category cat cat_id category_id product product_id prod sku brand model_id order_id orderid
invoice invoice_id transaction tx txid payment pay amount price total cost subtotal tax
discount coupon promo currency_code cart cart_id basket checkout buy purchase quantity qty
stock shipment shipping delivery tracking parcel booking booking_id reservation ticket
ticket_id event event_id venue seat room hotel flight airline trip tour offer deal
coupon_code redeem voucher points reward credit balance wallet transfer withdraw deposit
fund fee rate exchange convert swap bridge chain network wallet_address address_line street
region province zipcode postcode lat lng latitude longitude radius distance range area
location geo ip ip_address user_agent agent device platform app_version os browser
time_zone source_type utm_source utm_medium utm_campaign utm_term utm_content gclid fbclid
msclkid clickid affiliate aff partner pid promo_code share shared embed iframe frame
src_url proxy proxy_url fetch fetch_url remote remote_url remote_image feed feeds rss atom
sitemap json xml html_fragment partial fragment section tab sub subpage child parent node
nodes args arg params param parameter parameters options option opt config settings setting
pref preference flag feature enable disable status active visible published draft live
channel slug handle alias nick nickname first_name last_name full_name display_name about
bio links social website web home homepage source_url dst outbound search_query q1 p1
user_name user_email user_query current_url page_url next_page prev previous skip take top
first last random rand seed cache nocache ts rnd order_field order_direction sort_field
sort_dir search_field search_term query_string qs kw keywords_query expression condition
criteria match matches regexp regex wildcard contains includes starts ends company org
organization group group_id team team_id tenant tenant_id project project_id workspace
workspace_id task task_id issue issue_id ticketnum case case_id request request_id
response response_id session_id visit visit_id click click_id impression conversion
campaign campaign_id ad ad_id banner creative landing landing_url destination_url
referrer_url incoming outgoing callback_data callbackdata state_data return_data
data_url next_url return_path redirect_url redirect_to url_to url_from url_src link_to
link_url external_link open_redirect go_to goto_url continue_url done done_url
success_redirect failure_redirect error_redirect not_found no_found
""".split()

# de-duplicate while keeping order, then fix the count to exactly 376
_HIDDEN_PARAMS = list(dict.fromkeys(_HIDDEN_CANDIDATES))
_HIDDEN_PARAMS = _HIDDEN_PARAMS[:376]

HIDDEN_PARAMS_COUNT = 376

# Small core set used first when hidden-param budget is limited
CORE_HIDDEN_PARAMS = [
    "q", "query", "search", "s", "id", "page", "url", "redirect", "next", "callback",
    "file", "path", "view", "template", "lang", "name", "email", "user", "debug", "test",
    "action", "type", "format", "ref", "return",
]


def hidden_params() -> list[str]:
    """Return the 376-name hidden parameter wordlist."""
    return list(_HIDDEN_PARAMS)
