<?php
/**
 * Class Api Author Plugins
 *
 * Exposes the plugin author's other plugins (fetched from the WordPress.org
 * plugins API) for the admin sidebar "Our Other Plugins" section.
 *
 * @package Authorsy
 */
namespace Authorsy\Core\Settings;
defined( 'ABSPATH' ) || exit;

use Authorsy\Base\Api;
use Authorsy\Utils\Singleton;

class Api_Author_Plugins extends Api {
    use Singleton;

    /**
     * Store api namespace
     *
     * @var string
     */
    protected $namespace = 'authorsy/v1';

    /**
     * Store rest base
     *
     * @var string
     */
    protected $rest_base = 'author-plugins';

    /**
     * Plugin author slug on WordPress.org.
     *
     * @var string
     */
    const AUTHOR_SLUG = 'apselo';

    /**
     * Transient key used to cache the author plugins response.
     *
     * @var string
     */
    const CACHE_KEY = 'authorsy_author_plugins';

    /**
     * Register rest route
     *
     * @return void
     */
    public function register_routes() {
        register_rest_route(
            $this->namespace, $this->rest_base, [
                [
                    'methods'             => \WP_REST_Server::READABLE,
                    'callback'            => [ $this, 'get_author_plugins' ],
                    'permission_callback' => function () {
                        return current_user_can( 'manage_options' );
                    },
                ],
            ]
        );
    }

    /**
     * Get this author's other plugins from the WordPress.org API (cached 12h).
     *
     * @return \WP_REST_Response
     */
    public function get_author_plugins() {
        $cache = get_transient( self::CACHE_KEY );
        if ( false !== $cache ) {
            return rest_ensure_response( $cache );
        }

        if ( ! function_exists( 'plugins_api' ) ) {
            require_once ABSPATH . 'wp-admin/includes/plugin-install.php';
        }

        $response = plugins_api(
            'query_plugins',
            [
                'author'   => self::AUTHOR_SLUG,
                'per_page' => 12,
                'fields'   => [
                    'icons'             => true,
                    'short_description' => true,
                    'active_installs'   => true,
                ],
            ]
        );

        $plugins = [];

        if ( ! is_wp_error( $response ) && ! empty( $response->plugins ) ) {
            foreach ( $response->plugins as $plugin ) {
                $plugin = (array) $plugin;

                // Skip Authorsy itself and any entry without a slug.
                if ( empty( $plugin['slug'] ) || 'authorsy' === $plugin['slug'] ) {
                    continue;
                }

                $icon = '';
                if ( ! empty( $plugin['icons'] ) ) {
                    $icons = (array) $plugin['icons'];
                    foreach ( [ '2x', '1x', 'svg', 'default' ] as $size ) {
                        if ( ! empty( $icons[ $size ] ) ) {
                            $icon = $icons[ $size ];
                            break;
                        }
                    }
                }

                $name = isset( $plugin['name'] ) ? wp_strip_all_tags( $plugin['name'] ) : $plugin['slug'];
                $desc = isset( $plugin['short_description'] ) ? wp_strip_all_tags( $plugin['short_description'] ) : '';

                $plugins[] = [
                    'slug' => $plugin['slug'],
                    // Decode HTML entities (e.g. &amp;, &#8211;) so the React UI can render the text directly.
                    'name' => html_entity_decode( $name, ENT_QUOTES, 'UTF-8' ),
                    'desc' => html_entity_decode( $desc, ENT_QUOTES, 'UTF-8' ),
                    'icon' => $icon,
                    'url'  => 'https://wordpress.org/plugins/' . $plugin['slug'] . '/',
                ];
            }
        }

        // Cache for 12 hours (even an empty result, to avoid hammering the API).
        set_transient( self::CACHE_KEY, $plugins, 12 * HOUR_IN_SECONDS );

        return rest_ensure_response( $plugins );
    }
}
