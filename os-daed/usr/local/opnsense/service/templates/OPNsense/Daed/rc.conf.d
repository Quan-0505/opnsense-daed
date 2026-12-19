{% if helpers.exists('OPNsense.Daed.general.enabled') and OPNsense.Daed.general.enabled == '1' %}
daed_enable="YES"
{% else %}
daed_enable="NO"
{% endif %}
