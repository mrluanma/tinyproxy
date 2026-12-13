/* tinyproxy - A fast light-weight HTTP proxy
 * Copyright (C) 1999 George Talusan <gstalusan@uwaterloo.ca>
 * Copyright (C) 2002 James E. Flemer <jflemer@acm.jhu.edu>
 * Copyright (C) 2002 Robert James Kaes <rjkaes@users.sourceforge.net>
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 2 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License along
 * with this program; if not, write to the Free Software Foundation, Inc.,
 * 51 Franklin Street, Fifth Floor, Boston, MA 02110-1301 USA.
 */

/* A substring of the domain to be filtered goes into the file
 * pointed at by DEFAULT_FILTER.
 */

#include "main.h"

#include <regex.h>
#include <fnmatch.h>
#include "filter.h"
#include "heap.h"
#include "log.h"
#include "reqs.h"
#include "conf.h"
#include "sblist.h"

#define FILTER_BUFFER_LEN (512)

struct filter_rule {
        union {
                regex_t cpatb;
                char *pattern;
        } u;
};

struct filterset {
        sblist *rules;
        unsigned int opts;
};

static void filter_rule_free (struct filter_rule *rule, unsigned int opts)
{
        if (opts & FILTER_OPT_TYPE_FNMATCH)
                safefree(rule->u.pattern);
        else
                regfree (&rule->u.cpatb);
}

/*
 * Compile a filter file into an immutable snapshot.  Workers can safely
 * use the snapshot while a later configuration generation is being built.
 */
struct filterset *filter_compile (const char *path, unsigned int opts)
{
        FILE *fd;
        struct filter_rule rule;
        char buf[FILTER_BUFFER_LEN];
        char *s, *start;
        int cflags, lineno = 0;
        struct filterset *set;

        fd = fopen (path, "r");
        if (!fd) {
                fprintf (stderr, "filter file %s: %s\n", path, strerror(errno));
                return NULL;
        }

        set = safecalloc (1, sizeof(*set));
        if (!set)
                goto error_close;
        set->opts = opts;
        set->rules = sblist_new(sizeof(struct filter_rule),
                                4096/sizeof(struct filter_rule));
        if (!set->rules)
                goto error_set;

        cflags = REG_NEWLINE | REG_NOSUB;
        cflags |= (REG_EXTENDED * !!(opts & FILTER_OPT_TYPE_ERE));
        cflags |= (REG_ICASE * !(opts & FILTER_OPT_CASESENSITIVE));

        while (fgets (buf, FILTER_BUFFER_LEN, fd)) {
                ++lineno;
                /* skip leading whitespace */
                s = buf;
                while (*s && isspace ((unsigned char) *s))
                        s++;
                start = s;

                /*
                 * Remove any trailing white space and
                 * comments.
                 */
                while (*s) {
                        if (isspace ((unsigned char) *s))
                                break;
                        if (*s == '#') {
                                /*
                                 * If the '#' char is preceeded by
                                 * an escape, it's not a comment
                                 * string.
                                 */
                                if (s == buf || *(s - 1) != '\\')
                                        break;
                        }
                        ++s;
                }
                *s = '\0';
                s = start;

                /* skip blank lines and comments */
                if (*s == '\0')
                        continue;

                memset(&rule, 0, sizeof(rule));
                if (opts & FILTER_OPT_TYPE_FNMATCH) {
                        rule.u.pattern = safestrdup(s);
                        if (!rule.u.pattern)
                                goto error_rules;
                } else {
                        int err = regcomp (&rule.u.cpatb, s, cflags);
                        if (err != 0) {
                                fprintf (stderr,
                                         "Bad regex in %s: line %d - %s\n",
                                         path, lineno, s);
                                goto error_rules;
                        }
                }
                if (!sblist_add(set->rules, &rule)) {
                        filter_rule_free (&rule, opts);
                        goto error_rules;
                }
        }
        if (ferror (fd)) {
                fprintf (stderr, "error reading filter file %s: %s\n",
                         path, strerror(errno));
                goto error_rules;
        }
        fclose (fd);
        return set;

error_rules:
        while (sblist_getsize(set->rules)) {
                struct filter_rule *p = sblist_get(set->rules,
                                                   sblist_getsize(set->rules) - 1);
                filter_rule_free (p, opts);
                --set->rules->count;
        }
        sblist_free(set->rules);
error_set:
        safefree(set);
error_close:
        fclose(fd);
        return NULL;
}

void filterset_free (struct filterset *set)
{
        size_t i;

        if (!set)
                return;
        if (set->rules) {
                for (i = 0; i < sblist_getsize(set->rules); ++i)
                        filter_rule_free (sblist_get(set->rules, i), set->opts);
                sblist_free(set->rules);
        }
        safefree(set);
}

/* Return 0 to allow, non-zero to block */
int filter_run (struct config_s *conf, const char *str)
{
        struct filter_rule *p;
        struct filterset *set = conf->filterset;
        size_t i;
        int result;

        if (!set)
                goto COMMON_EXIT;

        for (i = 0; i < sblist_getsize(set->rules); ++i) {
                p = sblist_get(set->rules, i);
                if (set->opts & FILTER_OPT_TYPE_FNMATCH)
                        result = fnmatch (p->u.pattern, str, 0);
                else
                        result =
                            regexec (&p->u.cpatb, str, (size_t) 0, (regmatch_t *) 0, 0);

                if (result == 0) {
                        if (!(set->opts & FILTER_OPT_DEFAULT_DENY))
                                return 1;
                        else
                                return 0;
                }
        }

COMMON_EXIT:
        if (!(conf->filter_opts & FILTER_OPT_DEFAULT_DENY))
                return 0;
        else
                return 1;
}
