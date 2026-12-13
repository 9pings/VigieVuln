const fs = require("node:fs");
const path = require("node:path");

module.exports = function drupal7Tree(root, { composer = true } = {}) {
	const files = {
		"includes/bootstrap.inc": "<?php define('VERSION', '7.101');\n",
		"modules/system/system.module": "<?php\n",
		"modules/system/system.info": 'name = System\ncore = 7.x\nversion = "7.101"\nproject = "drupal"\n',
		"sites/all/modules/views/views.info": 'name = Views\ncore = 7.x\nversion = "7.x-3.20"\nproject = "views"\n',
		"sites/all/modules/views/views.module": "<?php\n",
		...(composer ? { "composer.json": '{"name":"fixture/drupal7","require":{}}\n' } : {}),
	};
	for (const [file, text] of Object.entries(files)) {
		fs.mkdirSync(path.dirname(path.join(root, file)), { recursive: true });
		fs.writeFileSync(path.join(root, file), text);
	}
};
