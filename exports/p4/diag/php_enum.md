# Liet ke file .php trong docroot (nguon dac quyen, theo ma nguon)

Script `scripts/gt_php_enum.py`, quy tac `range/gen/v2/gt/privileged_php.py`. Chua giao voi phat hien cua thu vien, chua tinh tran/recall.

| app | .php | (a) entry | (b) include | (c) khong xac dinh | file tinh |
|---|---|---|---|---|---|
| wordpress | 1289 | 127 | 972 | 190 | 1814 |
| phpmyadmin | 2335 | 4 | 2331 | 0 | 1136 |
| adminer | 63 | 2 | 61 | 0 | 27 |

## wordpress

Ly do: `a:bac_cau` 1, `a:bootstrap` 122, `a:define` 4, `b:config` 2, `b:guard` 55, `b:libdir` 915, `c:chi_khai_bao` 9, `c:khac` 8, `c:rong` 4, `c:template_html` 169
- (a): `/wp-admin/credits.php`, `/wp-admin/user-edit.php`, `/wp-admin/export-personal-data.php`, `/wp-admin/post.php`, `/wp-trackback.php`, `/wp-admin/user/privacy.php`, `/wp-admin/privacy.php`, `/wp-admin/index.php`, `/wp-admin/user/admin.php`, `/wp-admin/network/site-themes.php`
- (b): `/wp-includes/SimplePie/src/Sanitize.php`, `/wp-includes/blocks/comments-pagination-numbers.php`, `/wp-includes/rest-api/fields/class-wp-rest-meta-fields.php`, `/wp-admin/includes/plugin-install.php`, `/wp-includes/blocks/video.php`, `/wp-admin/includes/user.php`, `/wp-includes/SimplePie/library/SimplePie/Decode/HTML/Entities.php`, `/wp-includes/block-bindings/post-data.php`, `/wp-includes/rest-api/endpoints/class-wp-rest-font-faces-controller.php`, `/wp-includes/class-wp-term-query.php`
- (c): `/wp-content/themes/twentytwentyfive/patterns/hero-overlapped-book-cover-with-links.php`, `/wp-content/themes/twentytwentyfive/patterns/template-query-loop.php`, `/wp-content/themes/twentytwentyfour/patterns/text-title-left-image-right.php`, `/wp-content/themes/twentytwentyfive/patterns/template-home-posts-grid-news-blog.php`, `/wp-content/plugins/akismet/views/predefined.php`, `/wp-content/themes/twentytwentythree/patterns/hidden-no-results.php`, `/wp-content/plugins/akismet/wrapper.php`, `/wp-content/themes/twentytwentyfour/patterns/cta-services-image-left.php`, `/wp-content/themes/twentytwentyfive/patterns/template-single-offset.php`, `/wp-content/themes/twentytwentyfive/patterns/event-3-col.php`

## phpmyadmin

Ly do: `a:bootstrap` 3, `a:define` 1, `b:config` 1, `b:guard` 4, `b:libdir` 620, `b:vendor` 1706
- (a): `/show_config_errors.php`, `/index.php`, `/js/messages.php`, `/url.php`
- (b): `/vendor/paragonie/sodium_compat/namespaced/Core/Salsa20.php`, `/vendor/twig/twig/src/Node/Expression/Binary/PowerBinary.php`, `/vendor/phpmyadmin/sql-parser/src/Components/ExpressionArray.php`, `/vendor/symfony/config/Loader/ParamConfigurator.php`, `/vendor/paragonie/sodium_compat/src/Core32/Util.php`, `/vendor/ramsey/uuid/src/Generator/CombGenerator.php`, `/vendor/ramsey/uuid/src/Codec/OrderedTimeCodec.php`, `/vendor/twig/twig/src/TokenParser/UseTokenParser.php`, `/vendor/paragonie/sodium_compat/src/Core32/XChaCha20.php`, `/libraries/classes/Dbal/ResultInterface.php`
- (c): 

## adminer

Ly do: `a:bootstrap` 1, `a:request_superglobal` 1, `b:guard` 1, `b:libdir` 60
- (a): `/index.php`, `/adminer.php`
- (b): `/plugins/backward-keys.php`, `/plugins/drivers/clickhouse.php`, `/plugins/dump-xml.php`, `/plugins/login-ssl.php`, `/plugin-loader.php`, `/plugins/config.php`, `/plugins/version-noverify.php`, `/plugins/remote-color.php`, `/plugins/login-reverse-proxy.php`, `/plugins/login-servers.php`
- (c): 
